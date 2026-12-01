---
description: "How RSigma interprets Sigma value modifiers such as contains, re, cidr, base64offset, and windash where the specification is open, compared with pySigma."
---

# Value Modifiers

{{ added "0.24.0" }}

This page describes how the evaluator and the converters interpret Sigma value modifiers where the specification leaves room for interpretation. The behavior follows the [Sigma specification](https://github.com/SigmaHQ/sigma-specification/blob/0c857d07da0e71eaaab2d667b3cce6f2c8469578/specification/sigma-appendix-modifiers.md) and matches pySigma unless a section says otherwise. For keywords and modifiers without a field name, see [Keywords and Conditions](conditions.md).

## Modifier chains

A detection key is a field name followed by a pipe-separated modifier chain, such as `CommandLine|windash|contains`. Each modifier may appear once per key: `Field|neq|neq` and `Field|base64|base64` are parse errors. Contradictory combinations, such as `|contains|startswith` or `|base64|base64offset`, are rejected when the rule is compiled.

## Wildcards

`*` matches any run of characters and `?` matches exactly one, including newlines, so `foo*bar` matches a multi-line value that starts with `foo` and ends with `bar`. The string operator decides which ends of the value are anchored:

| Modifier | Wildcard value | Matches |
|----------|----------------|---------|
| none | `net*user` | The whole value starts with `net` and ends with `user`. |
| `startswith` | `net*user` | The value starts with `net` and contains `user` anywhere after it. |
| `endswith` | `sys*.exe` | The value ends with `.exe` and contains `sys` anywhere before it. |
| `contains` | `net*user` | `net` appears somewhere before `user`. |

A backslash escapes `*`, `?`, and itself, so `\*` is a literal asterisk.

## Case sensitivity

String matching is case-insensitive unless the key has `|cased`. Case folding uses Unicode lowercase, so `Ä` matches `ä`. Lowercasing the dotted capital `İ` (U+0130) produces `i` followed by a combining dot, so `İ` does not match a plain `i`.

`|fieldref|cased` compares the two fields case-sensitively. This is an rsigma extension that pySigma rejects; the PostgreSQL and Fibratus backends convert it, and the `test` backend, which mirrors pySigma's text output, rejects it with `UnsupportedModifier`. {{ added "0.24.0" }} Both modes compare the fields' values as text, so `|fieldref|cased` treats the number `5` and the string `"5"` as equal, as every other string matcher does. See [`fieldref`](#fieldref). {{ added "unreleased" }}

## Encodings

The encoding modifiers transform the value before it is matched. When several apply, they run in a fixed order regardless of their position in the key: `windash`, then one of `wide` (alias `utf16le`), `utf16be`, or `utf16`, then one of `base64` or `base64offset`.

- `windash` makes every `-`, `/`, `–` (en dash), `—` (em dash), and `―` (horizontal bar) in the value interchangeable with the others. Wildcards keep their meaning, so `dir*-s` matches `dir C:\ /s`.
- `wide` encodes the value as UTF-16LE, `utf16be` as UTF-16BE, and `utf16` as UTF-16LE with a byte-order mark. Without a following base64 modifier, the encoded value is matched against the event field as text, so the field must carry the NUL bytes of the UTF-16 encoding. Only ASCII values can be matched this way.
- `base64` encodes the value. `base64offset` produces the three encodings of the value at each byte alignment inside a larger base64 string, and drops the leading and trailing characters that depend on the surrounding bytes, as pySigma does.

A value with a wildcard cannot be combined with `base64` or `base64offset`, because a base64 encoding has no way to represent "any characters". Such a rule is rejected when it is compiled.

### The windash expansion budget

{{ added "unreleased" }}

Each dash character in a `windash` value multiplies the variants it stands for by 5, and `base64offset` encodes each variant three times, so a value with k dash characters stands for 5^k variants (3 x 5^k with `base64offset`). Values without a dash character are not counted. The variants of one detection item may not exceed 4,096, which allows up to five dash characters in a single value, and those of all the items of one rule or filter may not exceed 16,384.

The parser rejects a rule over the budget with an error that names the rule and the field, IR lowering checks the budget again after processing pipelines (so a pipeline cannot add dashes past it), and `rule lint` reports the same rules as [`windash_expansion_too_large`](lint-rules.md#modifier-and-related-hygiene-10). `rule validate`, `engine eval`, `engine daemon`, and `backend convert` therefore accept and reject the same rules. A pipeline with `apply_modifiers: first` leaves a rule over the budget unexpanded, so it is rejected the same way.

Evaluation does not expand the variants: a value with dash characters and no base64 step compiles into one regular expression with a character class of the five dashes at each dash position, which matches exactly the strings the variants match. Its compile time and memory grow with the length of the value, not with the number of variants.

Backends convert encoding modifiers as pySigma does: each variant becomes a plain string match, and the variants are ORed together. The windash budget applies to conversion too. Without a base64 step, a UTF-16 variant contains NUL characters, which the PostgreSQL and Fibratus backends reject with `UnsupportedValue`. {{ added "0.24.0" }}

## Modifiers in pipelines

Modifiers apply when a rule is compiled or converted, after every processing pipeline has run, so pipeline value transformations such as `replace_string` and `set_value` see the raw value. pySigma applies them when it parses the rule. A pipeline that sets `apply_modifiers: first` applies `contains`, `startswith`, `endswith`, and the encoding modifiers to the values before its transformations run, as pySigma does. See [When modifiers apply](../guide/processing-pipelines.md#when-modifiers-apply). {{ added "unreleased" }}

## Placeholders and `expand`

With `|expand`, `%name%` in a value is a placeholder. A backslash escapes `%` as well as `*`, `?`, and itself: `100\%` is a literal percent sign, and `C:\Users\\%user%` is a backslash followed by the `user` placeholder. A placeholder name is non-empty and contains no `*`, `?`, or backslash.

A processing pipeline with a [`value_placeholders`](../guide/processing-pipelines.md) transformation replaces placeholders with the values of its `vars:`. Several multi-value variables in one value expand to their Cartesian product. Every referenced variable must exist; an unresolved variable is a pipeline error unless the transformation sets `allow_unresolved: true` to opt into runtime substitution. When every placeholder is resolved this way, the value is an ordinary string match: wildcards and string modifiers such as `|contains` apply, and backends convert it like any other value. `wildcard_placeholders` replaces every handled placeholder with `*`, whether or not a variable is defined. Pipeline placeholder transformations ignore values without `|expand`. {{ added "0.24.0" }}

A placeholder that is not passed through a placeholder transformation is filled in from the event at match time: `%user%` takes the value of the event's `user` field. Runtime placeholders are an rsigma extension, and a value with a runtime placeholder cannot use wildcards or encoding modifiers.

A runtime placeholder resolves from its field the same way [`fieldref`](#fieldref) reads the referenced field: {{ added "unreleased" }}

- A string resolves to itself, including an empty string. A number or a boolean resolves to its text (`42`, `1.5`, `true`). {{ added "unreleased" }}
- An array resolves to each of its strings, numbers, and booleans, at any nesting depth, and the item matches when any of them does: `Host|expand: '%dcs%'` matches `{"Host": "dc2", "dcs": ["dc1", "dc2"]}`. With several array placeholders in one value, every combination of their values, in template order, is tried, as `value_placeholders` expands multi-value variables; `%user%@%domain%` with two users and two domains matches four addresses. Matching follows the template through the event value instead of building each combination, so its cost grows with the number of array values rather than with the number of combinations, and a [budget](#runtime-placeholder-budget) bounds it. {{ added "unreleased" }}
- A field that is missing, `null`, or an object, or an array with no string, number, or boolean in it, leaves the placeholder unresolved, and an unresolved value never matches, as `fieldref` never matches a missing field. A `not` filter on such a value therefore keeps the match: `selection and not filter` with `Attributes|contains|expand: '%known_cdcs%'` in the filter fires for an event without `known_cdcs`. With `neq`, an unresolved value matches, as for any missing field. {{ added "unreleased" }}
- A placeholder in a value without a field name (a keyword item such as `'|contains|expand': 'run %user%'`) resolves from the event and then searches every value of the event, as a keyword does. The placeholder field itself is one of the values searched, so a value that is only `%user%` matches any event that has a `user` field. {{ added "unreleased" }}

### Runtime placeholder budget {#runtime-placeholder-budget}

{{ added "unreleased" }}

The values a runtime placeholder holds come from the event, so an event can make matching costly. Matching walks the template along the value with one pass per placeholder: each placeholder costs at most the value's length times its candidate count, or one Aho-Corasick scan of the value, never the product of the candidates. Four placeholders of 128 values each match a command line in under 2,000 steps; a product would be 268 million combinations. A value no combination can fit costs nothing: equality rejects a value shorter or longer than every combination, the other operators reject one shorter than every combination, and `startswith` and `endswith` only read as much of the start or end of the value as the longest combination, so a long tail or head does not make them costly. [`fieldref`](#fieldref) comparisons, whose referenced values also come from the event, count the same way.

The steps (a candidate read or compared, a byte scanned or built into an automaton, or an automaton match) count against one budget per rule evaluation: every `expand` and `fieldref` item of the rule, every array member an [array block](../guide/array-matching.md) tests, and every value a field-less item searches draw on it. A field-less item spends at most 4,096 steps on each event value it searches, so values that cannot match do not use up the budget before the one that does. An item reads its placeholder or referenced field once per evaluation, and every array member and event value reuses what it read. Each [filter rule](#filters-and-the-budget) applied to the rule has a budget of the same size. The budget is `--runtime-placeholder-budget` on [`engine eval`](../cli/engine/eval.md) and [`engine daemon`](../cli/engine/daemon.md), and the `eval.runtime_placeholder_budget` and `daemon.engine.runtime_placeholder_budget` config keys. The default of 1,000,000 steps is about 500 times what such a rule needs against a command line and 30 times what it needs against a 4 KiB value, and bounds a crafted event to tens of milliseconds per rule.

A comparison that runs out of the budget stops and is undecided, and so is everything it decides: its `neq` form, a condition's `not` over it, an array block's `[none]`, and a `not` inside an extended array block. `and` and `or` stay decided when another operand settles them, so `selection and filter` is false when `selection` is false, whatever `filter` does. Then:

- A rule whose condition is undecided fires, and its detection carries `"evaluation": "undecided_budget"`, so an event cannot inflate the arrays a rule reads to hide from it. {{ added "unreleased" }}
- A filter whose condition is undecided does not exclude the detection, which then carries the same marker, so an event cannot inflate the arrays a filter reads to suppress a detection, however many negations the filter's condition has. {{ added "unreleased" }}

Every run-out is reported: `engine eval` prints a warning per rule on stderr when the input ends, and the daemon logs one naming the rule on its 1st, 2nd, 4th, 8th, and later powers of two, counts each rule evaluation that ran out in `rsigma_runtime_placeholder_budget_exceeded_total`, and counts each detection fired with the marker in `rsigma_eval_undecided_total`, by rule. {{ added "unreleased" }}

### Filters and the budget {#filters-and-the-budget}

{{ added "unreleased" }}

A filter rule is compiled once and shared by every rule it targets, and the daemon evaluates it once per event however many of those rules fire. A rule takes at most 64 filters (`rsigma_eval::MAX_FILTERS_PER_RULE`): `rule validate`, `engine eval`, `engine daemon`, and the MCP `validate_rules` tool reject a 65th with `rule '<rule id>' has more than 64 filters: filter '<filter id>' is one too many`, naming the rule and the filter by id, or by title when they have none. The [`|windash` limit](#the-windash-expansion-budget) of 16,384 variants counts a rule's own items and those of its filters together.

Loading a rule with runtime placeholders prints a warning that names the rule and its placeholders: `engine eval` writes it to stderr, the daemon logs it on every load, and `rule validate` counts and lists such rules. `--runtime-placeholders allow` silences the warning, and `--runtime-placeholders reject` refuses such rules as compile errors; see [`engine eval`](../cli/engine/eval.md). `rule lint -p` reports each detection item whose placeholders the given pipelines leave for match time, as [`unresolved_placeholder`](lint-rules.md#unresolved_placeholder), and [`expand_without_placeholder`](lint-rules.md#expand_without_placeholder) flags `|expand` on values that have no placeholder. {{ added "unreleased" }}

Conversion cannot fill a placeholder from an event, so `backend convert` rejects a rule with a runtime placeholder with an `unresolved placeholder(s)` error that names the placeholders and where they occur, including the filter rule that added them. See [Rule conversion](../guide/rule-conversion.md). {{ added "unreleased" }}

## `fieldref`

`A|fieldref: B` compares the value of field `A` with the value of field `B` in the same event. `|fieldref|contains`, `|fieldref|startswith`, and `|fieldref|endswith` test whether `A` contains, starts with, or ends with `B`. The comparison is case-insensitive unless the key has `|cased`.

Each field contributes its strings, numbers, and booleans, at any array depth, and the item matches when any value of `A` satisfies the operator against any value of `B`. Numbers and booleans compare as their text: an integer as its digits, any other number as its shortest decimal form without an exponent (`1.0` is `1`, `1.5e-7` is `0.00000015`), and booleans as `true` and `false`. `null` values and objects have no text and are skipped. A field that is missing, or holds no string, number, or boolean (`null`, `{}`, `[]`, `[null, {}]`), makes the item not match. `%` and `_` in a referenced value have no wildcard meaning. {{ added "unreleased" }}

| `A` | `B` | `A\|fieldref: B` |
|-----|-----|-------------------|
| `"x"` | `["y", "x"]` | matches |
| `["a", "b"]` | `["b", "c"]` | matches: the arrays share `b` |
| `["a"]` | `["a", "b"]` | matches |
| `[]` | `[]` | does not match: neither has a value |
| `null` | `null` | does not match |
| `{"k": 1}` | `{"k": 1}` | does not match: objects are skipped |
| `5` | `"5"` | matches, with or without `\|cased` |

{{ added "unreleased" }}

Before this, `fieldref` compared two arrays, two `null` values, or two objects as whole values, so only identical arrays matched, two `null` fields matched each other, a scalar never matched an array that contained it, the substring operators never matched an array referenced field, and `|fieldref|cased` compared typed values. Rules that relied on whole-value equality match differently now. {{ added "unreleased" }}

`|fieldref|neq` matches when no value of `A` satisfies the operator against any value of `B`, and also when either field is missing or has no values. {{ added "unreleased" }}

The values of `B` are read once per rule evaluation and put in a hash set or an Aho-Corasick automaton when there are many, so an array block testing every member of a large array against a large `B` costs the members plus the values of `B`, not their product. Every comparison counts against the [runtime placeholder budget](#runtime-placeholder-budget), and a comparison that runs out is undecided as an `expand` match is. {{ added "unreleased" }}

Backends that convert `fieldref` produce queries that match the same events, or reject the rule: see the [PostgreSQL](backends/postgres.md), [Fibratus](backends/fibratus.md), and [LynxDB](backends/lynxdb.md) backend pages.

## `re`

A regex is case-sensitive unless the key has `|i`. `|m` makes `^` and `$` match at line breaks, and `|s` lets `.` match a line break. Backends render the flags rather than dropping them: the `test`, LynxDB, and Fibratus backends prepend an inline group such as `(?im)`, and PostgreSQL uses `~*` for `|i` and the `(?w)` embedded option for `|m`. `|cased` has no effect on a regex; pySigma and the `test` backend reject it. {{ added "0.24.0" }}

## `cidr`

A `cidr` value is an IPv4 or IPv6 network written as `address/prefix`, such as `10.0.0.0/8` or `2001:db8::/32`. As in pySigma, a value with host bits set, such as `10.1.2.3/8`, is rejected when the rule is compiled or converted, because the address would silently stand for a different network. {{ added "0.24.0" }}

## Numbers

An integer value, with or without `gt`, `gte`, `lt`, or `lte`, matches and compares exactly, including above 2^53, where a 64-bit float can no longer represent every integer. `pid: 9007199254740993` matches the event value `9007199254740993` and the string `"9007199254740993"`, but not `9007199254740992`. Against a float event value, the comparison is exact too: `9007199254740992.0` equals `9007199254740992` and is less than `9007199254740993`. A value with a fractional part compares as a 64-bit float. Backends render the integer digits exactly, and an integer keyword searches for exactly those digits. {{ added "0.25.0" }}

JSON event numbers are read the way PostgreSQL `jsonb` stores them, so a rule matches the same events in `engine eval`, the daemon, and a converted PostgreSQL query. `-0.0` reads as `0`. A number written with an exponent that leaves no fractional digits and fits a 64-bit integer, such as `9.007199254740993e15`, reads as that exact integer (here `9007199254740993`), where a 64-bit float would round it to `9007199254740992`; `90071992547409930e-1` keeps a fractional digit and reads as a float. Other numbers read as 64-bit floats, correctly rounded. A float compares and matches as its shortest decimal form, so the string matcher `Field: '1'` matches the event value `1.0`. Library callers get this reading with [`rsigma_eval::event::parse_json`](../library/eval.md). {{ added "unreleased" }}

## Time parts

`minute`, `hour`, `day`, `week` (ISO week), `month`, and `year` read the field as a timestamp in UTC and match the extracted component, so `ts|hour: 12` matches `2024-07-10 12:30:00.500`. The field may be an RFC 3339 string, `YYYY-MM-DD` followed by `T` or a space and `HH:MM:SS` with an optional fractional second, or an epoch number in seconds or milliseconds (values above 10^12 are milliseconds). These are the formats the correlation engine accepts for event timestamps. A value in any other format never matches. {{ added "0.25.0" }}

## `exists`

`Field|exists: true` matches when the field is present in the event, including when its value is `null`. `Field|exists: false` matches only when the field is absent.

## `neq`

`neq` negates the whole detection item. `Field|neq: [a, b]` matches when the field is neither `a` nor `b`, and it also matches when the field is missing or `null`. The same applies to `|fieldref|neq`: the item matches unless some value of the field equals some value of the referenced field. {{ added "unreleased" }} With `exists`, `neq` inverts the presence check, so `Field|exists|neq: true` matches when the field is missing, like `Field|exists: false`.

To require the field to be present, add a separate `Field|exists: true` item to the same selection.

## Empty value lists

`Field: []` is a null check: it matches when the field is missing or `null`, as in pySigma. `Field|neq: []` matches when the field has a non-null value. An empty value list without a field name is rejected, and so is `|all` with no values, such as `Field|contains|all: []`, which pySigma accepts. `|all` with a single value is accepted and matches like the same value without `|all`; `rule lint` flags it as [`single_value_all_modifier`](lint-rules.md#modifier-and-related-hygiene-10) and can remove the modifier.
