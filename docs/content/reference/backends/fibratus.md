---
description: "RSigma Fibratus backend reference: convert Sigma rules into Fibratus rule YAML for kernel-event detection on Windows endpoints, with options and mappings."
---

# Fibratus Backend

{{ added "0.15.0" }}

The `fibratus` backend converts Sigma rules into [Fibratus](https://github.com/rabbitstack/fibratus) rule YAML, the rule format consumed by Fibratus's open-source kernel-event detection and EDR engine. It is the first conversion target aimed at an endpoint sensor rather than a centralized log store; the produced rules drop directly into a Fibratus installation's `Rules/` directory and are accepted by the same loader that ships with the upstream rules library.

For the workflow walkthrough see [Rule Conversion](../../guide/rule-conversion.md#fibratus). For Fibratus-side operational topics (rule installation, alerting sinks, the filter language, the macro library) see the [Fibratus documentation](https://www.fibratus.io/).

## How it differs from PostgreSQL and LynxDB

Fibratus is a runtime detection engine, not a log store. Three differences drive the backend design:

- **Case-insensitive matching needs an operator switch, not a wrapper.** Fibratus's plain operators (`=`, `contains`, `startswith`, `endswith`, `matches`, `in`, `intersects`) are case-sensitive; the `i`-prefixed cousins (`icontains`, `istartswith`, ...) and the `~=` string-equality operator are not. Sigma defaults to case-insensitive matching, so the backend emits the case-insensitive forms by default and flips to the bare forms only when Sigma's `|cased` modifier is present (or when `-O case_sensitive=true` is set globally). Plain literal equality (no `*`/`?` wildcards) uses the dedicated string-equality operators (`~=` default, `=` cased) instead of a wildcard match because they evaluate more efficiently and read the way the upstream rules library writes literal equality; `imatches`/`matches` are reserved for values that actually carry wildcards. The `evt.name` event discriminator always uses the exact `=` operator, matching the macro and rules libraries.
- **Regex is a function call, not an operator.** Fibratus has no `=~`-style regex operator; instead it exposes the [`regex(field, 'pat1', 'pat2', ...) = true`](https://www.fibratus.io/) filter function. Sigma `|re` lowers to that call; the negated form uses a leading `not`. The underlying RE2 engine rejects PCRE-only constructs (lookarounds, backreferences); patterns that use those return a structured `UnsupportedModifier` rather than emitting something Fibratus would reject at load time.
- **YAML envelope, not query string.** Every rule emits as a complete YAML document with `name`, `id`, `version`, `description`, `labels`, `condition`, `min-engine-version`, and optional `action`. The `version` field is the rule content version, required by the loader. Multi-rule output is `---`-separated so the entire stream loads as a valid YAML stream. {{ added "0.28.0" }} A `condition` or `description` that contains a line break other than `\n` (such as `\r` or U+2028) or another non-printable character is written as an escaped double-quoted scalar instead of a block scalar, and so are inline values and label keys, so rule content cannot add keys such as `action` to the document.

Fibratus has a native `not` operator and no parser envelope, so the backend ships no De Morgan negation push-down (unlike Loki) and no stream-selector machinery.

## Backend options

Pass with `-O key=value` (repeatable). Unknown keys are silently ignored so forward-compatible flags can be added without breaking existing invocations.

| Option | Default | Purpose |
|--------|---------|---------|
| `action` | unset | Comma-separated list of Fibratus actions to append to each rule envelope (`-O action=kill,isolate` emits `action: [- name: kill, - name: isolate]`). |
| `min_engine` | `3.0.0` | Value written to the `min-engine-version:` field of every emitted rule. |
| `version` | `1.0.0` | Value written to the required `version:` field (the rule content version) of every emitted rule. Sigma has no equivalent attribute; the Fibratus loader rejects a rule that omits it. |
| `use_macros` | `true` | When `true`, rewrites recognized condition clause runs into idiomatic Fibratus macro calls (`spawn_process`, `create_thread`, `write_file`, `read_file`, `open_file`, `create_file`, `set_value`, `open_process`, `open_thread`, ...). The recognizer walks top-level `and` clauses and greedy-longest-match-replaces contiguous runs that match a macro's clause sequence (single-clause forms like `evt.name = 'CreateProcess'` and multi-clause runs like `evt.name = 'CreateFile' and file.operation ~= 'OPEN' and file.status ~= 'Success'`). Each clause is matched against both the exact (`=`) and case-insensitive (`~=`) operator forms, so it recognizes the same macros regardless of `-O case_sensitive`. Set to `false` to keep the raw `evt.name = '...'` forms. |
| `default_logsource` | `windows` | Accepted backend option with default `windows`. Not consulted during conversion today; pipeline matching uses the rule's own logsource and the pipeline YAML. |
| `emit_metadata` | `true` | When `false`, omit the `description:` and `labels:` blocks. Useful when the target Fibratus install already enriches rule metadata from another source. |
| `max_repeated_slots` | `5` | Maximum number of repeated/distinct sequence stages the backend generates when emulating `event_count` or `value_count` correlation. Thresholds above the cap return `UnsupportedCorrelation`. |
| `temporal_permute` | `false` | When `true`, expands a `temporal` (any-order) correlation into one ordered sequence document per permutation of the referenced rules (so any matching order alerts), capped at N <= 3 (1/2/6 documents). Larger correlations return `UnsupportedCorrelation`. Each document gets a distinct title and id suffix so Fibratus treats them as separate rules. |
| `correlation_method` | unset | Override a rule's own `rsigma.window` for this conversion (pySigma-style). Two values: `sliding` (the native Fibratus `sequence ... maxspan` form) and `session` (degraded sliding sequence + warning). `tumbling` is intentionally absent because Fibratus cannot represent it; passing it returns `UnsupportedCorrelation`. `rsigma backend formats fibratus` lists the available methods. |
| `gap` | unset | Default session gap (e.g. `5m`, `2h`) for rules that request a session window without declaring their own `rsigma.gap`. Used only in the warning text the degraded session path emits; the rendered Fibratus query still relies on `maxspan` for the time-window cap because the engine has no `maxpause`-style primitive. A rule's own `rsigma.gap` always wins. |
| `case_sensitive` | `false` | Force the bare (case-sensitive) operators globally. Equivalent to setting `\|cased` on every value. |

## Modifier mapping

Verified against the Fibratus backend's unit tests at [`crates/rsigma-convert/src/backends/fibratus`](https://github.com/timescale/rsigma/tree/main/crates/rsigma-convert/src/backends/fibratus).

| Sigma feature | Fibratus filter expression |
|---------------|----------------------------|
| Field equality (literal, no wildcards) | `field ~= 'value'` (Sigma defaults to case-insensitive matching; `~=` is Fibratus's case-insensitive string-equality operator). With `\|cased`: `field = 'value'`. The `evt.name` discriminator always uses `=`. |
| `contains` modifier | `field icontains 'value'` (case-insensitive default); `field contains 'value'` with `\|cased`. |
| `startswith`/`endswith` modifier | `field istartswith 'value'`/`field iendswith 'value'`; bare form with `\|cased`. |
| Wildcards (`*`, `?`) in the value | `field imatches '*pat?ern*'`; bare `matches` with `\|cased`. A `contains`, `startswith`, or `endswith` value with a wildcard becomes a glob with the operator's leading or trailing `*`, such as `field imatches 'net*user*'` for `startswith: 'net*user'`, because the substring operators treat `*` as a literal character. {{ added "0.24.0" }} |
| Literal `*` or `?` (escaped in Sigma) | Kept verbatim outside a glob: `field icontains 'a*b'`. A glob has no escape for them, so a value that mixes wildcards with a literal `*` or `?` renders as an anchored regex, such as `regex(field, '(?is)^a\\*b.*$') = true`. {{ added "0.24.0" }} |
| Multi-value list (OR, "any of") | A single list-operator clause: `field iin ('a', 'b')` for literals, `field imatches ('a*', 'b?')` when any value carries a wildcard, `field icontains ('a', 'b')`, `istartswith`, or `iendswith` for the substring modifiers (bare `in`/`matches`/`contains`/... with `\|cased`). |
| Multi-value list with `\|all` ("all of") | AND-joined individual clauses (`field icontains 'a' and field icontains 'b'`); a list right-hand side is OR-only, so conjunction cannot collapse into one clause. |
| Regex (`re` modifier) | `regex(field, 'pattern') = true`, with the `i`, `m`, and `s` flags prepended as an inline group such as `'(?i)pattern'`; multi-value `\|re` collapses into a single variadic call `regex(field, 'p1', 'p2') = true`; the negated form is `not (regex(field, 'pattern') = true)`. Patterns using lookarounds (`(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`) or backreferences are rejected up-front with `UnsupportedModifier`. {{ added "0.24.0" }} RE2 refuses a repetition count above 1000, also as a product of nested counts, so a longer count is rewritten into a sequence of repetitions that each fit and match the same strings: `d{1001,1002}` becomes `(?:d){1000}(?:d)(?:d){0,1}`. {{ added "unreleased" }} The rewritten repetitions of one pattern may total at most 64 KiB; a rule past that fails conversion with a regex error naming the repetition, instead of expanding a count near 2^32 into gigabytes. {{ added "unreleased" }} |
| CIDR (`cidr` modifier) | `cidr_contains(field, '10.0.0.0/8')`; multi-value `\|cidr` collapses into a single variadic call `cidr_contains(field, '10.0.0.0/8', '172.16.0.0/12')`. |
| Numeric compare (`gt`/`gte`/`lt`/`lte`) | `field > N`, `field >= N`, `field < N`, `field <= N`. |
| `exists: true`/`false` | `field != ''`/`field = ''`. Fibratus resolves a field the event lacks to its type's zero value, so absence is only observable as an empty string: a present empty string counts as absent, and absence on a numeric, boolean, or IP field is not expressible. {{ added "0.24.0" }} |
| `null` value | `field = ''` (Fibratus has no `null` token, and an absent field reads as an empty string, so a null comparison is an empty-string comparison that also matches a present empty value). |
| Field reference (`fieldref` modifier) | Depends on the two fields' types; see [Field references](#field-references). {{ added "unreleased" }} |
| `neq` | `not (field ~= 'value')` for a string, `not (field = N)` for a number, and `not (fieldref expression)` for a field reference, such as `not (ps.parent.name != '' and ps.exe ~= ps.parent.name)`. A list negates the whole item: `not (field iin ('a', 'b'))`. {{ added "unreleased" }} |
| List fields (`ps.args`, `dns.answers`, ...) | A list field holds several strings, and a match on any element counts, as for an array in `engine eval`. String matchers use the list forms: `field iin ('x')` (`in` with `\|cased`), `field imatches ('p*')` for a wildcard, and `field icontains ('x')`, `istartswith`, or `iendswith`, because Fibratus accepts only a parenthesized list on the right of a list field. `exists: true` is `field icontains ('')`, which holds when the list has an element, and `exists: false` and `null` negate it. {{ added "unreleased" }} `re`, `cidr`, and a wildcard value with a literal `*` or `?` test each element through `foreach`: `foreach(field, $e, regex($e, 'p') = true)` and `foreach(field, $e, (cidr_contains($e, '10.0.0.0/8') = true and not ($e contains ':')))`. Go reads an IPv4-mapped IPv6 address such as `::ffff:10.0.0.1` as IPv4 where rsigma keeps it IPv6, so an IPv4 network skips elements with a `:`, and an IPv6 network that holds mapped addresses (one that overlaps `::ffff:0:0/96`) is rejected. A boolean is `field iin ('true', '1', 'yes')` (or `'false', '0', 'no'`), the strings rsigma reads as that boolean. Numbers and numeric comparisons stay rejected: the elements are strings, and Fibratus compares strings only for equality, containment, prefixes, suffixes, and patterns, with no function that reads a string as a number. Scalar fields are unchanged. {{ added "unreleased" }} |
| Boolean `AND`, `OR`, `NOT` | Lowercase tokens; OR groups inside AND are explicitly parenthesized so the standard Sigma precedence is preserved. |
| Encoding modifiers (`windash`, `wide`, `utf16le`, `utf16be`, `utf16`, `base64`, `base64offset`) | One match per encoded variant, folded into a list clause: `ps.cmdline icontains (' -f ', ' /f ', ' –f ', ' —f ', ' ―f ')`. A UTF-16 encoding without a following `base64` or `base64offset` produces NUL characters, which a YAML rule cannot carry, and fails with `UnsupportedValue`. {{ added "0.24.0" }} |
| Keywords (unbound full-text search) | `UnsupportedKeyword`. Sigma keywords have no field, and Fibratus operators require a bound field, so there is no faithful lowering. Bind the search to a field via a pipeline if you need it. |

Integer, float, and boolean values keep their literal form (`evt.pid = 4`, `ps.is_protected = true`). Strings are single-quoted; `\` and `'` are backslash-escaped, and a line break is written as `\n`, the only escapes the Fibratus lexer accepts. {{ added "0.24.0" }}

## Field references

{{ added "unreleased" }}

Fibratus compares a field with another field by their runtime types: each field has one static type (a string, a list of strings, a number of a given width, an IP address, and so on), and a field the event lacks reads as its type's zero value. The backend looks the types up in a table generated from the pinned Fibratus field catalogue (`scripts/fibratus-field-types.py`; the Windows engine test checks it against the running Fibratus). A field the table does not list is treated as a string.

The conversion reproduces what [`fieldref`](../modifiers.md#fieldref) matches in `engine eval`, where any value of one field is compared with any value of the other as text, or fails with `UnsupportedModifier`:

| `A` | `B` | `A\|fieldref: B` | `A\|fieldref\|contains: B` (also `startswith`, `endswith`) |
|-----|-----|-------------------|------------------------------------------------------------|
| string | string | `(B != '' and A ~= B)`, `=` with `\|cased` | `(B != '' and A icontains B)`, bare operator with `\|cased` |
| number | number of the same width | `(B != 0 and A = B)` | rejected |
| string | list | `(A != '' and foreach(B, $e, $e ~= A, A))`: any element, `=` with `\|cased` {{ added "unreleased" }} | `(A != '' and A icontains B)`: any element |
| list | list | rejected: needs an equality test on every pair of elements | `A icontains B`: any pair |
| list | string | `(B != '' and foreach(A, $e, $e ~= B, B))`: any element, `=` with `\|cased` {{ added "unreleased" }} | `(B != '' and A contains B)` with `\|cased`; otherwise `(B != '' and foreach(A, $e, $e icontains B, B))` {{ added "unreleased" }} |
| any other pairing (a string with a number, IP, boolean, or time; numbers of different widths) | | rejected: Fibratus compares typed values, not their text | rejected |

The `!= ''` and `!= 0` guards stand for rsigma's rule that a missing field never matches: in Fibratus an absent field and a present empty string (or zero) are the same value, so an event that holds an empty string or zero there is treated as if it lacked the field. `in` and `iin` need a literal list (the parser requires a `(` after them), and `intersects` tests for a subset, so neither can compare two fields. [`foreach`](https://www.fibratus.io/) tests each element of a list against the other field, captured as its trailing argument; it cannot compare two lists element by element, because a `foreach` predicate may read only its own element, not the element of an enclosing `foreach`. A rejected rule reports the field names and types, such as `fieldref between list field 'ps.args' and list field 'ps.parent.args' needs an equality test on every pair of elements`.

## Field naming

Fibratus identifiers are lowercase dotted paths (`ps.exe`, `ps.cmdline`, `file.path`, `registry.path`, `net.dip`, `thread.callstack.symbols`). Sigma rules use PascalCase Windows-event field names (`Image`, `CommandLine`, `TargetFilename`, `TargetObject`, `DestinationIp`). The backend does not invent field renames on its own; the bundled `fibratus_windows` builtin pipeline does the translation per logsource category.

{{ added "0.28.0" }} Field names are emitted bare, so a field name must be one Fibratus identifier: a letter or `_`, then letters, digits, `_`, `.`, or `$`, with optional `[...]` index segments such as `evt.arg[exe]` or `ps.ancestor[0].name`. Any other field name, including in a correlation's `group-by` or `value_count` field, fails conversion with `invalid Fibratus field name`. Unmapped Sigma names such as `Image` still convert, and the Fibratus loader reports them as unknown fields.

Always pair the backend with `-p fibratus_windows` when converting upstream SigmaHQ Windows rules:

```sh
rsigma backend convert rules/windows/process_creation/ -t fibratus -p fibratus_windows
```

The pipeline maps logsource categories to `evt.name` discriminators and renames fields:

| Sigma logsource | Fibratus `evt.name` | Representative field renames |
|-----------------|---------------------|-------------------------------|
| `process_creation` | `CreateProcess` | `Image -> ps.exe`, `CommandLine -> ps.cmdline`, `ProcessId -> ps.pid`, `User -> ps.username` (on a Fibratus 3.0.0 `CreateProcess` event `ps.*` is the *created* child process); `ParentImage -> ps.parent.exe`, `ParentCommandLine -> ps.parent.cmdline`, `ParentProcessId -> ps.parent.pid` (the spawning process) |
| `process_termination` | `TerminateProcess` | `Image -> ps.exe`, `ProcessId -> ps.pid` |
| `file_event` (file creation) | `create_file` macro (`CreateFile` + `file.operation != 'OPEN'` + `file.status = 'Success'`) | `TargetFilename -> file.path`, `Image -> ps.exe`. Sigma `file_event` is a file *creation* event, so the disposition guard excludes plain opens and the rule does not fire on file access. The guard is injected as a negated equality (`not (file.operation ~= 'OPEN')`), which the macro recognizer folds into the macro's `!=` clause. |
| `file_access` (file open) | `open_file` macro (`CreateFile` + `file.operation = 'OPEN'` + `file.status = 'Success'`) | `FileName -> file.path`, `Image -> ps.exe`. Sigma `file_access` (Microsoft-Windows-Kernel-File ETW provider) is a file *open* event, so the disposition guard keeps only opens. |
| `file_delete` | `DeleteFile` | `TargetFilename -> file.path` |
| `network_connection` | `Connect` | `DestinationIp -> net.dip`, `DestinationPort -> net.dport`, `DestinationPortName -> net.dport.name`, `SourceIp -> net.sip`, `Protocol -> net.l4.proto` |
| `dns_query` | `QueryDns` | `QueryName -> dns.name`, `QueryStatus -> dns.rcode`, `QueryResults -> dns.answers` |
| `image_load` | `LoadModule` | `ImageLoaded -> module.path`, `OriginalFileName -> module.path`, `Signed -> module.signature.exists`, `Signature -> module.signature.subject` |
| `registry_set` | `RegSetValue` | `TargetObject -> registry.path`, `Details -> registry.data` |
| `registry_add` | `RegCreateKey` | `TargetObject -> registry.path` |
| `registry_delete` | `RegDeleteKey` | `TargetObject -> registry.path` |
| `create_remote_thread` | `create_remote_thread` macro (`CreateThread` + `evt.pid != 4` + `evt.pid != thread.pid`) | `SourceImage -> ps.exe`, `SourceProcessId -> ps.pid`, `TargetProcessId -> thread.pid`, `TargetImage -> evt.arg[exe]`, `StartAddress -> thread.start_address`, `StartModule -> thread.start_address.module`, `StartFunction -> thread.start_address.symbol`. The cross-process guards (excluding the System process and same-process threads) are injected as negated equalities the recognizer folds into the macro. |
| `driver_load` | `LoadModule` | `ImageLoaded -> module.path`, `Signed -> module.signature.exists`, `Signature -> module.signature.subject` |
| `process_access` | `OpenProcess` | `SourceImage -> ps.exe`, `SourceProcessId -> ps.pid` (the caller); `TargetImage -> evt.arg[exe]`, `TargetProcessId -> evt.arg[pid]` (the opened process, exposed as event arguments; the upstream 3.0.0 LSASS-access rule tests `evt.arg[exe] imatches '?:\Windows\System32\lsass.exe'`); `GrantedAccess -> ps.access.mask.names` (named access-right slice) |

Field names target the Fibratus 3.0.0 registry. The legacy `image.*` namespace is deprecated in favor of `module.*` for loaded executables/DLLs, and DNS fields live under `dns.*` (not `net.dns.*`). Sigma fields with no 3.0.0 equivalent (`SignatureStatus`, `Hashes`, `Imphash` under `image_load`/`driver_load`; `DestinationHostname`, `Initiated` under `network_connection`) are intentionally not mapped, so a rule that depends on one fails conversion rather than emitting a field the loader rejects.

The pipeline injects the `evt.name` discriminator as the *first* condition (via `add_condition`'s `prepend: true`), so the emitted rule leads with the cheapest, most selective predicate (`spawn_process and ...`) and Fibratus short-circuits before evaluating the rest of the rule body.

A final `change_logsource` transformation tags every matched rule with `product: windows`, `service: fibratus` so downstream tooling can re-route by service.

## ATT&CK tags

Sigma `tags:` entries are flattened into the `labels:` block Fibratus expects. The mapping mirrors how the [upstream Fibratus rules library](https://github.com/rabbitstack/fibratus/tree/master/rules) names ATT&CK labels:

- `attack.<tactic_short_name>` becomes `tactic.id` + `tactic.name` + `tactic.ref` via a static MITRE ATT&CK lookup.
- `attack.t<NNNN>` (a base technique) becomes `technique.id` + `technique.ref`.
- `attack.t<NNNN>.<sub>` (a sub-technique) becomes `subtechnique.id` + `subtechnique.ref`. The parent `technique.*` keys are only emitted if the rule *also* carries the base-technique tag; the backend does not invent a parent technique because doing so would diverge from the rule author's stated tags.
- Anything else passes through as `tag.<original>: <original>` so the YAML loader sees a string value rather than a typed bool.

```yaml
tags:
  - attack.defense_evasion
  - attack.t1055
  - attack.t1055.001
```

becomes

```yaml
labels:
  tactic.id: TA0005
  tactic.name: Defense Evasion
  tactic.ref: 'https://attack.mitre.org/tactics/TA0005/'
  technique.id: T1055
  technique.ref: 'https://attack.mitre.org/techniques/T1055/'
  subtechnique.id: T1055.001
  subtechnique.ref: 'https://attack.mitre.org/techniques/T1055/001/'
```

## Output formats

Pick with `-f <format>`. Four formats; `default`, `yaml`, and `rule` are aliases for the same YAML envelope:

### `default` (alias `yaml`, `rule`)

One YAML rule document per Sigma rule, separated by `---`:

```yaml
name: Suspicious cmd via Explorer
id: 11111111-2222-3333-4444-555555555555
version: 1.0.0
description: |
  Detect cmd.exe spawned by explorer.exe with whoami in args.
labels:
  tactic.id: TA0002
  tactic.name: Execution
  tactic.ref: 'https://attack.mitre.org/tactics/TA0002/'
condition: >
  spawn_process and ps.exe iendswith '\\cmd.exe'
  and ps.parent.exe iendswith '\\explorer.exe' and ps.cmdline icontains 'whoami'
min-engine-version: 3.0.0
```

The leading `spawn_process` is the macro recognizer rewriting the raw `evt.name = 'CreateProcess'` clause the pipeline injects first; set `-O use_macros=false` to keep the raw `evt.name = 'CreateProcess'` form.

### `expr`

Filter expression only, no YAML envelope. Useful for piping into ad-hoc Fibratus run commands:

```text
spawn_process and ps.exe iendswith '\\cmd.exe' and ps.parent.exe iendswith '\\explorer.exe' and ps.cmdline icontains 'whoami'
```

## One file per rule

Fibratus loads one YAML rule per file from its `Rules/` directory, so the backend can write a separate file per converted rule instead of a single `---`-separated stream. This happens automatically when `--output` points at a directory: an existing directory, or a path with a trailing separator (which is created on demand). Each rule lands in `<title-slug>.yml`, ready to drop straight into the sensor:

```sh
rsigma backend convert rules/windows/ -t fibratus -p fibratus_windows -o ./Rules/
```

File stems are a snake_case slug of the rule title (`Detect Whoami` becomes `detect_whoami.yml`), matching the upstream rules-library naming style; the rule id and then a `rule` literal are fallbacks when a title slugifies to nothing, and colliding names get a numeric suffix (`same.yml`, `same_2.yml`) so no rule overwrites another. A rule that converts to several documents (a `temporal` correlation expanded with `-O temporal_permute=true`, for example) keeps them together in its one file. Without a directory `--output`, the whole stream goes to stdout or to the single file you name.

## Correlation rules

Fibratus 1.10+ uses an inline DSL inside `condition:` for stateful sequences; the backend lowers Sigma correlation rules to that DSL. Coverage matrix:

| Sigma correlation type | Fibratus mapping | Notes |
|------------------------|------------------|-------|
| `temporal_ordered` | `sequence` with one `\|...\|` stage per referenced rule in declaration order and a single sequence-level `by <group_by fields>` clause. | First-class. |
| `temporal` (any-order) | Same shape by default (ordered fallback documented in the rule description). With `-O temporal_permute=true` and N <= 3 referenced rules, the backend emits one ordered sequence per permutation (N!: 1, 2, or 6 documents per correlation) so any matching order alerts; permutations get distinct title and id suffixes (`(order: r1 -> r2)`, `-perm-<idx>`). | N > 3 returns `UnsupportedCorrelation`. |
| `rsigma.window: sliding` (default) | Native: the `sequence ... maxspan <duration>` DSL is itself a sliding total-span constraint per stage, so the rule's `timespan` becomes `maxspan` and nothing else changes. | -- |
| `rsigma.window: tumbling` | Unsupported (`UnsupportedCorrelation`): Fibratus has no calendar-aligned bucket primitive. | Drop the attribute (default `sliding`) or convert with `-O correlation_method=sliding`. |
| `rsigma.window: session` (with `rsigma.gap`) | Degraded sliding sequence with a warning: the rule still emits as `sequence ... maxspan <timespan>`, but the per-step gap is NOT enforced because Fibratus has no `maxpause`-style primitive. The warning surfaces on stderr at `rsigma backend convert` time. | A `-O gap=<duration>` provides a default for rules that do not declare their own `rsigma.gap`. |
| `event_count` with `gte`/`gt` threshold up to `-O max_repeated_slots` | `sequence` with N repeated stages of the referenced rule. | Default cap: 5. |
| `value_count` over a single `field:` with the same threshold cap | `sequence` with N stages plus pairwise inequality constraints using positional pattern bindings (`field != $1.field and field != $2.field and ...`). | Single-field only. |
| `event_count` or `value_count` with `lt`/`lte`/`eq`/`neq` predicates, ranges, or thresholds above the cap | `UnsupportedCorrelation` | The bounded-sequence emulation only expresses "at least N occurrences". |
| `value_sum`, `value_avg`, `value_percentile`, `value_median` | `UnsupportedCorrelation` | Fibratus has no running-sum or quantile primitive. |
| Absence conditions (negated rule references) | `UnsupportedCorrelation` | Fibratus sequences have no way to express "no B in the window"; the RSigma engine evaluates them at an event-time deadline. {{ added "unreleased" }} |

The `group-by` fields are shared by every referenced rule, so the join is emitted once as a sequence-level `by field1, field2, ...` clause (after `maxspan`, before the stages), matching the upstream rules-library style. No inline `$1.<field> = <field>` bindings are needed for multi-field group-by.

Example: 3 failed authentications from the same source IP within 5 minutes lowers to

```yaml
name: Brute force from single source
id: 22222222-aaaa-bbbb-cccc-000000000002
version: 1.0.0
description: |
  3 failed logins from the same source within 5 minutes.
labels:
  tactic.id: TA0006
  tactic.name: Credential Access
  tactic.ref: 'https://attack.mitre.org/tactics/TA0006/'
  technique.id: T1110.001
  technique.ref: 'https://attack.mitre.org/techniques/T1110/001/'
condition: >
  sequence
  maxspan 5m
  by net.sip
    |evt.name = 'AuthFail'|
    |evt.name = 'AuthFail'|
    |evt.name = 'AuthFail'|
min-engine-version: 3.0.0
```

## Caveats and follow-ups

- **`create_remote_thread` cross-process guards.** The Sigma logsource lowers to the `create_remote_thread` macro, which is `create_thread` plus `evt.pid != 4` (exclude the System process) and `evt.pid != thread.pid` (the target thread lives in another process). The pipeline injects both guards as negated equalities the recognizer folds back into the macro. `TargetImage` maps to the `evt.arg[exe]` event argument and `TargetProcessId` to `thread.pid` (the cross-process pointer the macro itself uses).
- **`|all` multi-value lists.** A Fibratus list right-hand side (`field in (...)`, `field icontains (...)`, ...) carries OR ("any of") semantics, so the AND semantics of Sigma's `|all` modifier cannot collapse into a single list clause; those values stay AND-joined as separate clauses.
- **Named pipes (`pipe_created`).** Fibratus has no visibility into named-pipe events without a dedicated kernel driver, so the `pipe_created` logsource is intentionally not mapped; such rules fall through unmapped (and fail conversion) rather than aliasing to an unrelated event.

## Related material

- [Fibratus documentation](https://www.fibratus.io/): runtime, rule language, alerting.
- [Fibratus rules library](https://github.com/rabbitstack/fibratus/tree/master/rules): the hand-authored upstream detection corpus whose style the converter follows.
- [Rule Conversion guide](../../guide/rule-conversion.md): broader workflow including pipeline composition, output handling, and multi-backend strategies.
