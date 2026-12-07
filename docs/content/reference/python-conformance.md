---
description: "How rsigma measures agreement with pySigma: the clean-room matcher suite, pySigma's own matching tests, the SigmaHQ corpus report, and every known difference."
---

# pySigma Conformance

{{ added "unreleased" }}

`RSigmaMatcher` from the [pySigma backend](../guide/pysigma-backend.md) promises pySigma's `SigmaMatcher` behavior on top of the rsigma engine. The repository measures that promise three ways, all under `python/pysigma-backend-rsigma/` and all run by the `pysigma-backend.yml` workflow.

## Clean-room suite

`tests/conformance/` holds cases written for this repository from the Sigma specification and the public behavior of `sigma.matching`, with no pySigma test code. Each case loads one collection into both `SigmaMatcher` and `RSigmaMatcher` with its default settings, matches the same events, and compares the matched rules, the number of events per match, and the group values. The cases cover event and raw-text handling, logsource dispatch, strings and wildcards, `cased`, numbers, booleans, `null`, `exists`, CIDR, `fieldref`, regular expression flags, the encodings and `windash`, `all` and `neq`, timestamp parts, `expand`, nested and dotted fields, array paths, `N of` selectors, `event_count` and `temporal` correlations, out-of-order events and window boundaries, state caps, repeated emission, numeric comparisons on missing fields, and sub-second timestamps.

`tests/conformance/expectations.yaml` lists every case where the two matchers differ, with a class and a one-line rationale. A case that differs without an entry fails, and so does a listed case that no longer differs, so the list stays exact. The classes are `rsigma-bug` (never allowed to merge), `pysigma-bug`, `spec-difference`, and `known-limitation`. The current entries:

| Case | Class | Rationale |
|------|-------|-----------|
| `array-paths` | `known-limitation` | pySigma's matcher treats bracketed array paths as literal field names. |
| `n-of-selector` | `pysigma-bug` | pySigma's condition parser rejects selector counts other than 1. |
| `timestamp-part` | `pysigma-bug` | pySigma's matcher rejects timestamp-part matchers. |
| `expand` | `pysigma-bug` | pySigma's matcher needs a pipeline to resolve `expand` placeholders. |

There are no `spec-difference` entries.

## pySigma's own matching tests

`scripts/pysigma/run_upstream_matching.py` clones pySigma at the tag of the installed version into a temporary directory, adds a `conftest.py` that replaces `sigma.matching.SigmaMatcher` with `RSigmaMatcher`, and runs pySigma's `tests/test_matching.py`. Nothing from the clone is committed. Tests that check behavior rsigma deliberately does differently are deselected in `tests/conformance/upstream_deselect.txt`, one test id and a reason per line:

- `get_matchers` and `rule_matchers` introspection, which returns compiled rule dicts instead of pySigma matcher objects.
- Error phases: rsigma reports problems at compile time, so match-phase error tests do not apply.
- Correlation state limits, counters, and eviction order, which follow rsigma's engine (see [Matching events in Python](../guide/pysigma-backend.md#matching-events-in-python)).
- `value_percentile`, whose percentile calculation differs between the engines.
- A dotted key in an event, which rsigma also resolves as a nested path.
- One extended-correlation case with an absent excluded rule.
- Tests that expect timestamp parts and keyword `null` values to be unsupported; rsigma supports them.
- Matching policies: regular expressions are compiled by rsigma, not by pySigma's policy engines.
- An unresolved placeholder test: placeholder resolution is left to rsigma pipelines.

Run it with the `engine` extra installed:

```bash
python scripts/pysigma/run_upstream_matching.py
```

## SigmaHQ corpus

`tests/conformance/corpus/` (pytest markers `corpus` and `engine`, with `SIGMA_CORPUS` pointing at a SigmaHQ checkout) loads the first 300 SigmaHQ rules into both matchers, synthesizes one positive event per rule from the first value of every detection item, and records whether each matcher fires the rule. It fails on any unclassified divergence or when agreement drops below 95%. The committed `report.json` and `report.md` record the latest run:

| Rules compared | Agreement | Classified divergences | Unclassified divergences |
|---------------:|----------:|-----------------------:|-------------------------:|
| 298 | 100.0% | 0 | 0 |

Regenerate the report with `RSIGMA_UPDATE_GOLDEN=1`:

```bash
cd python/pysigma-backend-rsigma
SIGMA_CORPUS=/path/to/sigma RSIGMA_UPDATE_GOLDEN=1 pytest -m corpus tests/conformance/corpus
```

## See also

- [pySigma Backend](../guide/pysigma-backend.md)
- [Python bindings](../library/python.md)
- [Benchmarks](../benchmarks.md)
