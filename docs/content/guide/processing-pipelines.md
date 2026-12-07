---
description: "Map Sigma rule fields to your log schema with pySigma-compatible processing pipelines in RSigma: static, builtin ECS and Sysmon, and dynamic pipelines."
---

# Processing Pipelines

Processing pipelines are RSigma's mechanism for transforming Sigma rules before they reach the engine or a backend. They handle the impedance mismatch between how Sigma rules name fields (`CommandLine`, `EventID`, `User`) and how your events actually name fields (`process.command_line`, `winlog.event_id`, `actor.user.name`). Pipelines are pySigma-compatible, so anything you write for pySigma works in RSigma, and most pipelines from the SigmaHQ pySigma backends work as well.

This page covers static pipelines (the bread and butter), builtin pipelines (`ecs_windows`, `sysmon`), and dynamic pipelines (external sources that refresh at runtime, including NATS and daemon-managed refresh).

## What pipelines do

A pipeline is a list of **transformations** applied to each rule in priority order before the rule is compiled or converted. Common transformations:

- Map field names: `CommandLine` becomes `process.command_line`.
- Inject conditions: every `process_creation` rule gets `EventID: 1` added.
- Set logsource: rewrite `product: windows` to `product: windows, service: sysmon`.
- Drop rules that target a different schema.
- Set backend-specific options like `postgres.table` or `index`.

All of this happens in memory, once, at engine load time (or whenever rules hot-reload). The compiled or converted output looks as if the rules had been written against your schema directly.

A pipeline YAML file looks like this:

```yaml
name: My ECS Mapping
priority: 20
transformations:
  - id: ecs_process_fields
    type: field_name_mapping
    mapping:
      CommandLine: process.command_line
      Image: process.executable
      ProcessId: process.pid
      ParentImage: process.parent.executable
    rule_conditions:
      - type: logsource
        product: windows
        category: process_creation
  - id: ecs_user_fields
    type: field_name_mapping
    mapping:
      User: user.name
      TargetUserName: user.target.name
    rule_conditions:
      - type: logsource
        product: windows
```

`priority: 20` controls ordering when multiple pipelines are chained (lower numbers run first). `rule_conditions` gates each transformation so it only runs against matching rules.

## Loading pipelines

Pass `-p NAME_OR_PATH` to any subcommand that accepts pipelines (`engine eval`, `engine daemon`, `backend convert`, `rule validate`, `rule fields`, `pipeline resolve`, `pipeline diff`). The flag is repeatable:

```bash
rsigma engine eval -r rules/ -p ecs_windows -e @events.ndjson
rsigma engine daemon -r rules/ -p ecs_windows -p custom-mappings.yml
rsigma engine eval -r rules/ -p ecs_linux -e @linux-events.ndjson
rsigma backend convert rules/ -t postgres -p crates/rsigma-convert/pipelines/ocsf_postgres.yml
rsigma rule validate rules/ -p sysmon
rsigma engine eval -r rules/ -p crates/rsigma-eval/pipelines/cim_events.yml -e @cim-events.ndjson
rsigma engine eval -r rules/ -p crates/rsigma-eval/pipelines/ocsf_events.yml -e @ocsf-events.ndjson
rsigma engine eval -r rules/ -p crates/rsigma-eval/pipelines/falcon_windows.yml -e @falcon-events.ndjson
rsigma engine eval -r rules/ -p crates/rsigma-eval/pipelines/udm_events.yml -e @udm-events.ndjson
```

The argument is first checked against [builtin pipelines](#builtin-pipelines). If no match, it is treated as a file path. Multiple pipelines are sorted by `priority` and applied in sequence.

A pipeline file must be a regular file (a symlink to one is fine) of at most 1 MiB. A FIFO, a device such as `/dev/zero`, or a directory fails with `not a regular file`, and a larger file with `pipeline file larger than 1 MiB`, without being read. {{ added "0.29.0" }}

Shipped path-only YAML under [`crates/rsigma-eval/pipelines/`](https://github.com/timescale/rsigma/tree/main/crates/rsigma-eval/pipelines) includes [`gcp_audit.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/pipelines/gcp_audit.yml), [`cim_events.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/pipelines/cim_events.yml), [`ocsf_events.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/pipelines/ocsf_events.yml), and [`falcon_windows.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/pipelines/falcon_windows.yml). Pass the file path; those names are not in `builtin_names()`. See [Canonicalizing Pipelines](../reference/canonicalizing-pipelines.md) and [Builtin Pipelines](../reference/builtin-pipelines.md). {{ added "0.27.0" }} The same directory also ships [`udm_events.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/pipelines/udm_events.yml) (Google SecOps UDM nested JSON for eval). {{ added "0.28.0" }}

## Builtin pipelines

RSigma embeds four ready-to-use pipelines in the binary, so common cases need no external file:

| Name | What it does |
|------|--------------|
| `ecs_windows` | Maps Sigma/Sysmon field names to Elastic Common Schema (ECS). Use with Winlogbeat, Elastic Agent, or any pipeline that produces ECS-shaped events. |
| `ecs_linux` | Maps Sigma field names to ECS for `product: linux` rules. Use with Filebeat, Elastic Agent, or other Linux shippers that emit ECS JSON. |
| `fibratus_windows` | Maps Sigma field names to Fibratus kernel-event fields. Use with `backend convert -t fibratus`. |
| `sysmon` | Adds `EventID` conditions to route by Sysmon event type, then rewrites the logsource to `product: windows, service: sysmon`. Use when evaluating against raw Sysmon JSON. |

```bash
rsigma engine eval -r rules/ -p ecs_windows -e '{"process.command_line": "whoami"}'
rsigma engine eval -r rules/ -p ecs_linux -e @linux-events.ndjson
rsigma engine daemon -r rules/ -p sysmon
```

Builtin pipelines are not file-watched (they are embedded at compile time). Updating them means upgrading RSigma.

See [Builtin Pipelines reference](../reference/builtin-pipelines.md) for the complete field maps and conditions inside each one.

## Transformations: the 27 types

Pipelines compose 27 transformation types. The most common ones in practice are:

| Transformation | What it does |
|----------------|--------------|
| `field_name_mapping` | Rename fields, `fieldref` targets, and the rule's `fields` list one-to-one or one-to-many (`CommandLine: [process.command_line, process.args]`). |
| `field_name_prefix_mapping` | Rename fields by prefix. |
| `field_name_prefix`/`field_name_suffix` | Add a static prefix or suffix to every field name. |
| `field_name_transform` | Case conversion (`lower`, `upper`, `snake_case`, `title`). |
| `add_condition` | Inject extra detection conditions (e.g. `EventID: 1` or `EventID: [12, 13, 14]` for OR-linked values). Keys take modifiers like rule detection keys, so `IpAddress\|cidr: 10.0.0.0/8` matches the network and an unknown modifier fails when the pipeline loads; `field_refs` injects field-to-field comparisons (`evt.pid: thread.pid`) instead of literals. `name` names the added detection (it must not collide with an existing one) and `template: true` substitutes `$category`, `$product`, and `$service` in string values. {{ added "0.24.0" }} The added condition becomes one more operand of the rule's top-level `and`, first with `prepend: true` and last otherwise, so many `add_condition` steps do not nest the rule condition. {{ added "0.29.0" }} |
| `drop_detection_item` | Remove matching detection items. |
| `change_logsource` | Modify `category`, `product`, `service`. |
| `replace_string` | Regex string replacement in values. `skip_special: true` leaves wildcards untouched and `interpret_special: true` parses wildcards in the replaced text. {{ added "0.24.0" }} |
| `map_string` | Map specific values to replacements. |
| `map_cidr` | Replace or expand networks in `cidr` items, matched as networks rather than text, one-to-many, without duplicating networks already listed. {{ added "unreleased" }} |
| `set_value` | Replace detection item values. `force_type: str` or `force_type: num` converts the value first. {{ added "0.24.0" }} |
| `set_state` | Store backend-relevant key/value pairs (`table`, `schema`, `index`) using `key` and `val` (`value` remains an alias). {{ added "0.24.0" }} |
| `set_custom_attribute` | Set per-rule attributes that engines and backends read (`rsigma.*`, `postgres.*`). |
| `value_placeholders` | Expand Sigma `%name%` placeholders in `\|expand` detection values (used with pipeline `vars:` and dynamic sources). |
| `query_expression_placeholders` | Backend query template envelope (used by `rsigma-convert`). Its `mapping`, `include`, and `exclude` parameters are rejected because no backend renders placeholders as query expressions. {{ added "0.24.0" }} |
| `nest` | Apply a group of transformations conditionally. |

`replace_string`, `map_string`, and `case` rewrite string values only: like pySigma, they leave `re`, `cidr`, and `fieldref` values unchanged, since those are a regular expression, a network, and a field name rather than text. `map_cidr` is the network counterpart for `cidr` values. {{ added "unreleased" }}

The full list with every field is in the [`rsigma-eval` README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/README.md#transformations-27-types). All transformations support the same three-tier condition system below.

### Extending private network ranges

`map_cidr` rewrites the networks in every `cidr` list that contains a mapped network, so one pipeline entry can widen the private ranges in every rule at once, without listing rule IDs. It widens negated filters and positive selections alike, so there is no need to choose between an inclusion and an exclusion per rule. {{ added "unreleased" }}

```yaml
name: client private ranges
priority: 10
transformations:
  - id: client_private_ranges
    type: map_cidr
    mapping:
      '192.168.0.0/16':
        - '192.168.0.0/16'      # keep the original network
        - '208.118.0.0/16'
        - '208.120.0.0/16'
        - '208.140.0.0/14'
        - '208.145.0.0/16'
        - '209.0.0.0/16'
      'fc00::/7': ['fc00::/7', '2001:db8::/32']
  - id: narrow_dest_range
    type: map_cidr
    mapping:
      '10.0.0.0/8': '10.20.0.0/16'   # one-to-one: replace the network
    field_name_conditions:
      - type: include_fields
        fields: [DestinationIp]
```

A matched value is replaced by the first replacement, and the other replacements are inserted right after it, in order. A network the item already lists is not duplicated. Matching is network equality, not containment: `10.0.0.0/8` matches `10.0.0.0/8` and nothing else, and spellings of the same network, such as `fe80::/10` and `fe80:0::/10`, are interchangeable. There is no rewriting of `'CLIENT: 192.168.'`-style string prefixes; rules that match private ranges as strings are not `cidr` items and are not changed. A one-to-many entry on a `cidr|all` item is an error, because appending networks would require the address to be in every network. Mapping entries are checked when the pipeline loads. A pipeline that uses `map_cidr` does not load in pySigma or sigma-cli. `rsigma pipeline diff` shows exactly which rules it changed.

## Conditions: when does a transformation run?

Every transformation can be gated by one or more conditions at three levels:

### Rule conditions

Apply at the rule level. Common types (the eval README lists every variant):

| Type | Fields |
|------|--------|
| `logsource` | `category`, `product`, `service` |
| `contains_detection_item` | `field`, optional `value` |
| `processing_item_applied` | `processing_item_id` (chain to prior steps) |
| `processing_state` | `key`, `val`, optional `op` (`eq`, `ne`, `gte`, `gt`, `lte`, `lt`) {{ added "0.24.0" }} |
| `is_sigma_rule`/`is_sigma_correlation_rule` | (no args) |
| `rule_attribute` | `attribute`, `value` |
| `tag` | `tag` |

```yaml
transformations:
  - id: drop_aws
    type: rule_failure
    message: "AWS rules not supported in this deployment"
    rule_conditions:
      - type: logsource
        product: aws
```

### Detection item conditions

Apply per detection item. Common types:

| Type | Fields |
|------|--------|
| `match_string` | `pattern`, `negate`, `cond` (`any` or `all`) {{ added "0.24.0" }} |
| `is_null` | `negate`, `cond` (`any` or `all`) {{ added "0.24.0" }} |
| `processing_item_applied` | `processing_item_id` |

### Field name conditions

Filter by field name. Common types:

| Type | Fields |
|------|--------|
| `include_fields` | `fields`, `mode` (`plain` or `re`; `match_type` is an alias) {{ added "0.24.0" }} |
| `exclude_fields` | `fields`, `mode` |

```yaml
transformations:
  - id: prefix_security_fields
    type: field_name_prefix
    prefix: "security."
    field_name_conditions:
      - type: include_fields
        fields: ["TargetUserName", "SourceIp"]
```

Each condition collection accepts either a list or a mapping keyed by condition identifier. List conditions receive the identifiers `"1"`, `"2"`, and so on. Use `<scope>_cond_op: and|or` to link a list, `<scope>_cond_not: true` to negate its result, or `<scope>_cond_expr` for an expression over mapped identifiers. The scopes are `rule`, `detection_item`, and `field_name`. `rule_cond_expression` remains an alias for `rule_cond_expr`. Expressions and `_cond_op` are mutually exclusive. Unknown transformation-item keys, invalid operators, and missing expression references are rejected instead of being ignored. {{ added "0.24.0" }}

```yaml
transformations:
  - type: field_name_mapping
    mapping:
      User: user.name
    rule_conditions:
      windows:
        type: logsource
        product: windows
      process:
        type: logsource
        category: process_creation
    rule_cond_expr: windows and process
    field_name_conditions:
      user:
        type: include_fields
        fields: [User]
    field_name_cond_expr: user
```

Conditions follow pySigma's semantics: {{ added "0.24.0" }}

- `match_string` and field-name regexes match from the start of the text, like Python's `re.match`. `match_string` sees a value as pySigma renders it after modifiers: `contains`, `startswith`, and `endswith` add their `*` wildcards, and literal `*` and `?` are escaped. Field references, regular expressions, CIDR values, numbers, comparisons, and encoded values never match. `negate` inverts each value's result before `cond` combines them.
- Field-name conditions select a detection item when its field name or the target of one of its field references matches, and `field_name_cond_not` negates that combined result.
- `processing_item_applied` as a field-name condition is true for a `fields` entry or field reference target that the transformation with that `id` renamed, and the mark follows later renames. As a detection-item condition it is true for an item that the transformation changed, and an item keeps the marks of the item it replaced.
- `processing_state` with `eq` or `ne` compares numbers by value, so `1` equals `1.0`.

Field-name transformations also rewrite `|fieldref` targets and the rule's `fields` list. Placeholder transformations only process values carrying the `|expand` modifier. `value_placeholders` expands the Cartesian product when a value contains several multi-value variables and fails if any variable is unresolved; set `allow_unresolved: true` on that transformation only when rsigma's runtime event-field substitution should handle the remainder. `wildcard_placeholders` replaces every handled placeholder with `*`, regardless of whether the variable is defined. Both placeholder transformations accept mutually exclusive `include` and `exclude` lists that select placeholder names to process. A placeholder that a filter leaves out stays a placeholder for a later transformation or, in `engine eval` and `engine daemon`, for runtime event-field substitution. Values without `|expand` are never expanded. As in the `expand` modifier, a backslash escapes `%`, so `\%name%` is literal text and `\\%name%` is a backslash followed by a placeholder. {{ added "0.24.0" }}

A placeholder left for runtime substitution takes its value from the event when it matches, and an event that lacks the field, or holds `null` or an object in it, does not match the item; see [Placeholders and `expand`](../reference/modifiers.md#placeholders-and-expand). A match whose placeholders hold more values than the rule's [step budget](../reference/modifiers.md#runtime-placeholder-budget) lets it read is undecided and reported: a rule left undecided fires with `"evaluation": "undecided_budget"`, and a filter left undecided does not suppress the detection. {{ added "0.29.0" }} `engine eval` and `engine daemon` warn about such rules when they load them, `--runtime-placeholders reject` refuses them, and `rule lint -p` reports the items the pipelines leave unresolved. {{ added "0.29.0" }}

Pipelines apply to filter rules too: a filter is merged into each rule it targets before the pipelines run, so field mappings and placeholder transformations reach the filter's fields in `engine eval`, `engine daemon`, and `backend convert` alike. {{ added "0.29.0" }}

### Differences from pySigma

rsigma accepts a few things pySigma rejects, and rejects a few things it cannot honor: {{ added "0.24.0" }}

- Condition expressions also work over list conditions, using their identifiers `1`, `2`, and so on. `rule_cond_expression` is accepted as an alias for `rule_cond_expr`.
- An invalid `*_cond_op` value is an error instead of being treated as `and`.
- A `type: include` transformation item is accepted as an alternative to the bare `include:` directive.
- `cond` on `match_string` and `is_null` defaults to `any`, and `is_null` also accepts `negate`.
- Placeholder expansion and one-to-many field mappings stop with an error past 4096 values or branches, because rsigma evaluates the expanded rule against every event. Across one rule, placeholder expansion stops past 65,536 values and one field-name transformation past 16,384 branches. {{ added "0.29.0" }}
- A `nest` transformation shares the pipeline state of its parent pipeline. Like pySigma, it applies each inner item under that item's own conditions and ignores detection-item and field-name conditions on the `nest` item itself.
- `processing_state` ordered comparisons (`gt`, `gte`, `lt`, `lte`) between values of different types are false instead of an error, and booleans never equal numbers.
- `regex` is a no-op because rsigma already matches strings case-insensitively, so `method: plain` (case-sensitive matching) is rejected. `field_name_transform` rejects `apply_keyword: true`, since keyword detections have no field name to transform.
- `\\%name%` in an `|expand` value is a backslash followed by a placeholder, following the Sigma escaping rules; pySigma treats the percent as escaped.
- Value transformations see a value before its modifiers apply, unless the pipeline sets `apply_modifiers: first`. See [When modifiers apply](#when-modifiers-apply). {{ added "0.29.0" }}

To run a pipeline in pySigma itself and evaluate the result in rsigma, use the [pySigma backend](pysigma-backend.md): it applies the pySigma pipeline, including its state, and hands rsigma the transformed rules as an IR document. {{ added "unreleased" }}

## When modifiers apply

rsigma keeps a value's modifiers on its detection item and applies them when it compiles or converts the rule, so a value transformation sees the raw value. pySigma applies them when it parses the rule, so its transformations see the modified value: `*foo*` for `contains: foo`, and `Zm9v` for `base64: foo`. The same rule and pipeline can then match different events: {{ added "0.29.0" }}

| Rule | Transformation | rsigma | pySigma |
|------|----------------|--------|---------|
| `F\|contains: foo` | `replace_string` with `regex: '^f'` and `replacement: b` | `F` contains `boo` | `F` contains `foo`, since `^f` does not match `*foo*` |
| `F\|contains: foo` | `set_value` with `value: bar` | `F` contains `bar` | `F` equals `bar` |
| `F\|base64: foo` | `replace_string` with `regex: Zm` and `replacement: XX` | `F` equals `Zm9v` | `F` equals `XX9v` |

A pipeline that sets `apply_modifiers: first` behaves like pySigma. Before its transformations run, `contains`, `startswith`, and `endswith` become `*` wildcards in the values, and `base64`, `base64offset`, `wide`, `utf16`, `utf16be`, and `windash` encode them. The item keeps `all`, `cased`, and `neq`. The default, `apply_modifiers: last`, leaves the modifiers on the item.

```yaml
name: Exact image paths
apply_modifiers: first
transformations:
  - type: set_value
    value: 'C:\Windows\System32\cmd.exe'
    field_name_conditions:
      - type: include_fields
        fields: [Image]
```

With this pipeline, `Image|endswith: '\cmd.exe'` becomes an exact match on the full path, as it does in pySigma. Without `apply_modifiers: first`, it would match any image path ending in `C:\Windows\System32\cmd.exe`.

The rewrite has these limits:

- It covers every rule the pipeline is applied to, whatever the conditions on its transformations. It can't be undone, so pipelines that run later also see the modified values.
- Items with any other modifier, such as `re`, `cidr`, `fieldref`, `expand`, `exists`, or a numeric comparison, keep their modifiers and raw values. So do values without a field name: they match anywhere in the event, so `*foo` there is a different match from `endswith: foo`.
- `base64offset` and `windash` produce several variants of each value, and each variant becomes a separate value that transformations see on its own. pySigma keeps the variants together, and its string transformations skip them. With `all`, each original value becomes its own item, ANDed with the others, because the variants of one value are alternatives. An item that also has `neq` keeps its modifiers, since `neq` negates the whole item and the split would change its meaning.
- Without transformations that change values, the rewritten rule matches the same events as the original. Converted queries can look different, because backends render a rewritten value as they would a value written with wildcards: LynxDB renders `*foo*` as the anchored regex `^.*foo.*$`, and `contains: foo` as the regex `foo`.
- pySigma rejects the `apply_modifiers` key, so a pipeline that sets it no longer loads in pySigma.

## Chaining pipelines

Multiple pipelines compose by `priority`. Lower runs first. Each pipeline carries its own internal state (`PipelineState`), so values set with `set_state` in one pipeline are visible only to subsequent transformations within the same pipeline. The CLI does not merge pipelines: each remains separate.

```bash
rsigma engine eval -r rules/ \
    -p pipelines/01-windows-base.yml \
    -p pipelines/02-ecs-mapping.yml \
    -p pipelines/03-org-overrides.yml
```

If two pipelines set the same custom attribute on the same rule, the last one wins.

## Inspecting the rewritten rule

Loading rules keeps only the compiled form, so the rewritten Sigma rule is not something you can read back off an engine. Two surfaces hand it to you.

From the CLI, [`pipeline diff`](../cli/pipeline/diff.md) prints the before/after rule AST and the transformation ids that fired:

```bash
rsigma pipeline diff -r rules/ -p sysmon --output-format json
```

From code, `transform_rule` and `transform_collection` return the rewritten rule alongside those same ids:

```rust
use rsigma_eval::{transform_collection, parse_pipeline};
use rsigma_parser::parse_sigma_yaml;

let pipelines = vec![parse_pipeline(&std::fs::read_to_string("windows.yml")?)?];
let collection = parse_sigma_yaml(&rule_yaml)?;

for transformed in transform_collection(&pipelines, &collection)? {
    // `logsource` reflects change_logsource; the detection block carries
    // whatever add_condition injected.
    println!(
        "{}: service={:?} applied={:?}",
        transformed.rule.title,
        transformed.rule.logsource.service,
        transformed.applied_items,
    );
}
```

`Engine::transform_rule` and `Engine::transform_collection` do the same over an engine's already-configured pipelines, without loading anything.

This is how a collector avoids keeping a second copy of the pipeline's mapping. If your pipeline routes Sigma categories to Sysmon event IDs with `add_condition`, add a closing `change_logsource` so the routing decision also lands on the logsource, which is what a consumer keying off `service` reads:

```yaml
  - id: sysmon_logsource
    type: change_logsource
    product: windows
    service: sysmon
    rule_conditions:
      - type: logsource
        product: windows
```

The builtin `sysmon` pipeline already ends with exactly that transformation.

Three notes on cost and correctness:

- These functions clone and re-transform, the same work the load path does. Call them once per rule set load or reload, never per event.
- They do not consume the rules. Pass the original, untransformed collection to `add_collection`, or apply pipelines once and load the result into an engine with no pipelines configured. Doing both to the same rules applies the pipelines twice.
- The free functions apply pipelines in the order of the slice you hand them, not by `priority`. Sort with `merge_pipelines` first if you are chaining several, which is what an engine does internally. The `Engine::` methods already use the engine's sorted pipelines.

When all you need is the rewritten logsource, skip the transform entirely and read it from the loaded rules: `Engine::rules()` exposes each `CompiledRule`, whose `logsource` already reflects `change_logsource`.

## Custom attributes (`rsigma.*` and `postgres.*`)

Transformations can write per-rule attributes that the engine and backends read. The most useful:

| Attribute | Read by | Effect |
|-----------|---------|--------|
| `rsigma.timestamp_field` | `engine daemon`, `engine eval` | Prepend a field name to the timestamp extraction priority list. |
| `rsigma.suppress` | correlation engine | Per-rule suppression window override. |
| `rsigma.action` | correlation engine | `alert` or `reset` after a correlation fires. |
| `rsigma.window` | correlation engine, backends | `sliding`, `tumbling`, or `session` window for one correlation. {{ added "0.29.0" }} |
| `rsigma.gap` | correlation engine, backends | Session gap for one correlation, set alongside `rsigma.window: session`. {{ added "0.29.0" }} |
| `rsigma.include_event` | detection engine | Embed the full event JSON in detection output for this rule. |
| `rsigma.correlation_event_mode` | correlation engine | `none`, `full`, `refs` for one rule. |
| `rsigma.max_correlation_events` | correlation engine | Per-window event cap for one rule. |
| `rsigma.max_group_entries` | correlation engine | Per-group window-state entry cap for one rule. |
| `postgres.table` | PostgreSQL backend | Override the target table for one rule. |
| `postgres.schema` | PostgreSQL backend | Override the schema. |
| `postgres.database` | PostgreSQL backend | Override the database. |

Use `set_custom_attribute` to write them:

```yaml
transformations:
  - id: keep_full_events_for_brute_force
    type: set_custom_attribute
    attribute: rsigma.include_event
    value: "true"
    rule_conditions:
      - type: rule_attribute
        attribute: id
        value: "brute-force-detection"
```

See [Custom Attributes reference](../reference/custom-attributes.md) for the full list.

## Dynamic pipelines

Static pipelines hardcode every value in YAML. Dynamic pipelines bind reusable [dynamic sources](../reference/dynamic-sources.md) into pipeline variables or transformation includes. Sources can fetch from HTTP APIs, local commands, files, or NATS subjects, and the same source can also be consumed by [`lookup` enrichers](enrichers.md#using-dynamic-sources-with-lookup-enrichers). pySigma later added similar file, HTTP, and command placeholder transformations for conversion ([SigmaHQ/pySigma#470](https://github.com/SigmaHQ/pySigma/issues/470)), inspired by this RSigma work. RSigma's model adds features aimed at streaming engines: detached `--source` files, refresh policies (`once`, interval, `watch`, `push`, `on_demand`), NATS, include directives, and hot-reload through the daemon HTTP API, most of which might not be relevant to rule conversion.

The complete binding syntax is in the [Dynamic Pipelines reference](../reference/dynamic-pipelines.md). Source declaration, refresh, and error semantics are in the separate [Dynamic Sources reference](../reference/dynamic-sources.md).

Typical use cases:
- A threat-intel feed publishes IOC lists. Reference them inside an `add_condition` so detection rules update without rule edits.
- A central config service hands out field mappings per environment. Reference them inside `field_name_mapping`.
- An on-prem catalog publishes which tables hold which event categories. Reference it inside `set_state` to route rules to the right `postgres.table` per logsource.
- A bus broadcasts pipeline updates. Subscribe over NATS and re-resolve on push.

### Source declaration

Declare sources in a standalone YAML file with a top-level `sources:` block and load it into the daemon with the repeatable `--source` flag. Declarations are independent of pipelines and can be shared with enrichers. The pipeline file references each source by its `id` through `${source.<id>}` expansion inside `vars:` (or inline `include:` directives); rules pick up the resolved values via the standard Sigma `%placeholder%` syntax handled by the `value_placeholders` transformation.

```yaml
# sources.yml -- loaded via `--source sources.yml`
sources:
  - id: ip_blocklist
    type: http
    url: https://feeds.example.com/blocklist.json
    format: json
    extract: ".ips"
    refresh: 300s
    timeout: 10s
    on_error: use_cached
    required: true

  - id: enrichment_rules
    type: command
    command: ["generate-transformations", "--format", "json"]
    format: json
    refresh: once
```

```yaml
# pipeline.yml -- loaded via `-p pipeline.yml`
name: dynamic_threat_intel
priority: 50
vars:
  blocklist: "${source.ip_blocklist}"

transformations:
  - id: expand_placeholders
    type: value_placeholders

  - include: ${source.enrichment_rules}
```

```bash
rsigma engine daemon -r rules/ -p pipeline.yml --source sources.yml
```

::: callout warning "Pipeline-embedded `sources:` is removed"
Declaring `sources:` inside the pipeline YAML (as opposed to a standalone file loaded with `--source`) is no longer accepted (tracked in [#137](https://github.com/timescale/rsigma/issues/137)). The parser rejects such a pipeline with a hard error. Migrate existing pipelines with `rsigma rule migrate-sources -p <dir-or-file> -o sources.yml` and load the resulting file with `--source sources.yml`.
:::

In rules, reference the var with the standard Sigma `%name%` placeholder:

```yaml
title: Connection to known-bad IP
logsource:
    category: network_connection
detection:
    selection:
        Action: 'allow'
        DestinationIp|expand: '%blocklist%'
    condition: selection
```

`${source.<id>}` substitution applies to `vars:` entries and to `include:` directives. Transformation field values such as `add_condition.conditions.<field>` are parsed as typed structures and do **not** substitute dynamic sources directly; route lists of values through `vars` plus `value_placeholders` as shown above. Single scalar substitutions inside transformation fields (such as `set_state.val`) follow the same pattern through `vars`.

A source declaration with a key that is unknown or does not apply to its `type:`, or with an unknown `format`, `on_error`, or `refresh` value, fails to load with an error naming the key or value. See [Dynamic Sources](../reference/dynamic-sources.md#schema). {{ added "0.28.0" }}

### Source types

| Type | Fetches | Notes |
|------|---------|-------|
| `file` | Local file content | Supports `refresh: watch` (re-reads on filesystem change). |
| `http` | HTTP GET/POST response | Supports `method`, `headers`, custom `timeout`. |
| `command` | Local command stdout | Killed after 30s, stdout capped at 10 MB, stderr capped at 64 KB. |
| `nats` | NATS subject messages | Requires `daemon-nats` feature. Subscribes for push updates. |

### Data formats

| Format | Parsed with |
|--------|-------------|
| `json` | `serde_json` |
| `yaml` | `yaml_serde` |
| `lines` | One value per line (produces a JSON array of strings) |
| `csv` | Comma-separated values |

### Extraction languages

After parsing, an optional `extract` expression selects a subset of the data. Three languages are supported. The plain-string shorthand is jq:

```yaml
# jq (default for plain strings)
extract: ".indicators[].ip"

# JSONPath
extract:
  type: jsonpath
  expr: "$.indicators[*].ip"

# CEL (Common Expression Language)
extract:
  type: cel
  expr: "data.indicators.filter(i, i.severity > 7).map(i, i.ip)"
```

| Language | Library | Best for |
|----------|---------|----------|
| `jq` | jaq | Complex transformations, array iteration, filtering. |
| `jsonpath` | jsonpath-rust | Simple path queries into nested JSON. Fastest of the three. |
| `cel` | cel | Typed expressions with filtering and aggregation. Slower; best for small datasets. |

See the [Dynamic Sources reference](../reference/dynamic-sources.md) for benchmarks and tradeoffs.

### Refresh policies

| Policy | Behavior |
|--------|----------|
| `once` | Fetch at startup only. |
| `<duration>` (`300s`, `5m`, `1h`) | Re-fetch on a fixed interval. |
| `watch` | File-system watch (file sources only). |
| `push` | NATS push delivery (NATS sources only). |
| `on_demand` | Fetch at startup, then only when triggered via SIGHUP, `POST /api/v1/sources/resolve`, or a NATS control message. |

### Error handling

| Policy | Behavior |
|--------|----------|
| `use_cached` | Serve the last successfully fetched value on failure. The default if the source has been resolved before. |
| `fail` | For required sources: block startup. For optional sources: log and use null. |
| `use_default` | Fall back to the `default` value declared in the source config. |

Required sources block the daemon's startup until they resolve. Optional sources (`required: false`) let the daemon start with a null fallback and retry in the background.

### Include directives

A whole block of transformations can be injected from a resolved source:

```yaml
transformations:
  - include: ${source.dynamic_transforms}
```

The source must resolve to a JSON array of transformation objects. Nested includes are rejected (max depth 1). Remote sources (HTTP/NATS) require `--allow-remote-include` on the daemon for security.

### Testing dynamic sources offline

`rsigma pipeline resolve` resolves sources from `--source-file` and prints the result without running the engine. Useful for testing config. Note the flag names: `--source-file` loads the standalone sources YAML (daemon/`rule validate` use `--source` for the same thing); `-s/--source` filters to one source ID.

```bash
rsigma pipeline resolve -p pipeline.yml --source-file sources.yml --pretty
rsigma pipeline resolve -p pipeline.yml --source-file sources.yml -s ip_blocklist
rsigma pipeline resolve -p pipeline.yml --source-file sources.yml --dry-run
```

`--dry-run` lists each source's type, refresh policy, and `required` flag without performing the actual fetch. Good for catching config typos before they hit production.

`rsigma rule validate --resolve-sources -p pipeline.yml --source sources.yml` extends validation to also exercise source resolution. Sources must be reachable for validation to pass, which makes this the check to run in CI for dynamic pipelines.

### Hot-reload and dynamic sources

The daemon's hot-reload mechanism extends to dynamic sources. The triggers:

| Trigger | What it does |
|---------|--------------|
| A referenced source value changes | Rebuilds rules from cached source values. A failed rebuild keeps the previous rules. |
| Filesystem change to a `.yml`/`.yaml` rules or pipeline file | Full reload of rules, pipelines, and dynamic sources. |
| `SIGHUP` | Same as a full reload. |
| `POST /api/v1/reload` | Same as a full reload. |
| `POST /api/v1/sources/resolve` | Re-resolves every dynamic source. The body is ignored. Rules reload only when a referenced value changes. |
| `POST /api/v1/sources/resolve/{source_id}` | Re-resolves that source. |
| `DELETE /api/v1/sources/cache/{source_id}` | Invalidates one source's cache and re-resolves it. A rebuild in between keeps the value the running rules use. {{ added "0.29.0" }} |
| NATS message on `rsigma.control.resolve` | Same as `POST /api/v1/sources/resolve`. The daemon subscribes on the server of a `nats://` input, with its `--nats-*` settings. {{ added "0.29.0" }} |

### Security model

Dynamic pipelines can run external commands and reach out over HTTP, so the daemon enforces hard limits:

| Limit | Default | Configurable |
|-------|---------|--------------|
| HTTP body size cap | 10 MB | Per source via `max_body_size`. |
| Command stdout size cap | 10 MB | Per source via `max_stdout`. |
| Command stderr size cap | 64 KB | Per source. |
| Command execution timeout | 30s | Per source via `timeout`. |
| HTTP fetch timeout | 30s | Per source via `timeout`. |
| Refresh interval minimum | 1s (clamped silently with a warning) | Cannot be lowered. |
| NATS message size cap | 10 MB | Cannot be raised. |
| CSV payload shape | 100,000 rows, 256 columns, 256-byte column names | Cannot be raised. {{ added "0.29.0" }} |
| YAML values after alias expansion | 1,000,000 | Cannot be raised. {{ added "0.29.0" }} |
| Parsed CSV or YAML text | 4 times the payload size cap | Through `max_body_size` or `max_stdout`. {{ added "0.29.0" }} |
| Remote `include` directives | Disabled by default | `--allow-remote-include` on the daemon. |

See [Security Hardening reference](../reference/security.md) for the full picture.

## OCSF pipelines

Three different OCSF touchpoints exist in RSigma; do not mix them:

| Mechanism | Purpose |
|-----------|---------|
| [`ocsf_events.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/pipelines/ocsf_events.yml) under `rsigma-eval` | **Eval rule rewrite** on live OCSF JSON input (`-p path/to/ocsf_events.yml`). |
| `?format=ocsf` on a daemon sink | **Output** serialization as OCSF Detection Finding (class 2004). See [OCSF Findings](ocsf-findings.md). |
| `ocsf_postgres*.yml` under `rsigma-convert` | **SQL conversion** field layout for `backend convert -t postgres`. |

Two convert pipelines ship under [`crates/rsigma-convert/pipelines/`](https://github.com/timescale/rsigma/tree/main/crates/rsigma-convert/pipelines) and are useful as starting points for PostgreSQL-backed deployments: {{ added "0.27.0" }}

| Pipeline | What it does |
|----------|--------------|
| `crates/rsigma-convert/pipelines/ocsf_postgres.yml` | Single-table: every event class routes to `security_events`. |
| `crates/rsigma-convert/pipelines/ocsf_postgres_multi_table.yml` | Per-logsource routing: process events to `process_events`, network events to `network_events`, etc. |

Use them as templates and copy/customize for your schema. They are typical examples of `field_name_mapping` plus `set_state` plus `set_custom_attribute` working together.

## See also

- [Canonicalizing Pipelines](../reference/canonicalizing-pipelines.md) for supported ECS, CIM, OCSF eval, and Falcon schemas and categories.
- [Builtin Pipelines reference](../reference/builtin-pipelines.md) for `ecs_windows`, `ecs_linux`, `sysmon`, `fibratus_windows`, and path-only canonicalizers.
- [Dynamic Pipelines reference](../reference/dynamic-pipelines.md) for source binding through `vars:` and `include:`.
- [Dynamic Sources reference](../reference/dynamic-sources.md) for the reusable source spec, extract languages, refresh, and errors.
- [Custom Attributes reference](../reference/custom-attributes.md) for every `rsigma.*` and `postgres.*` knob.
- [Security Hardening reference](../reference/security.md) for the resource limits enforced on dynamic sources.
- [CLI reference: `pipeline resolve`](../cli/pipeline/resolve.md) for the offline source-testing command.
- [CLI reference: `pipeline diff`](../cli/pipeline/diff.md) for inspecting how pipelines rewrite rules.
- [CLI reference: `rule migrate-sources`](../cli/rule/migrate-sources.md) for extracting legacy inline `sources:` blocks.
- [Library API: rsigma-eval](../library/eval.md) for embedding the pipeline engine in your own code.
