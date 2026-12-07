"""An rsigma-backed pySigma matcher.

The matcher compiles the collection into an IR document and evaluates events
with the in-process rsigma correlation engine. It never falls back to a
subprocess. Detection keywords are searched in the event's raw JSON, which the
matcher adds under the reserved top-level key ``"\\u0000rsigma_raw"`` when the
collection has keyword detections. ``errors`` only contains ``"compile"``
entries: rsigma raises no per-rule error while matching.
"""

from __future__ import annotations

import json
import math
from collections import OrderedDict
from collections.abc import Iterable
from datetime import UTC
from typing import Any, Self, cast

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationCondition, SigmaCorrelationRule
from sigma.exceptions import SigmaConfigurationError
from sigma.matching import Event, EventLogSource, SigmaMatch, SigmaMatchError
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaLogSource, SigmaRule
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem

try:
    import rsigma
except ImportError as error:  # pragma: no cover - exercised by the tests
    raise ImportError(
        "RSigmaMatcher requires the rsigma bindings; install them with "
        'pip install "pysigma-backend-rsigma[engine]"'
    ) from error

from ._document import single_document
from .rsigma import RSigmaBackend

_RAW_KEY = "\u0000rsigma_raw"


def _check_limit(name: str, value: int | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SigmaConfigurationError(f"{name} must be a positive integer or None")


def _count_entries(value: Any) -> int:
    if isinstance(value, list):
        return len(value) + sum(_count_entries(item) for item in value)
    if isinstance(value, dict):
        return sum(_count_entries(item) for item in value.values())
    return 0


def _has_keyword_detection(rule: SigmaRule) -> bool:
    def check(detection: SigmaDetection) -> bool:
        items = detection.detection_items
        if (
            len(items) == 1
            and isinstance(items[0], SigmaDetectionItem)
            and items[0].field is None
            and not items[0].modifiers
        ):
            return True
        return any(check(item) for item in items if isinstance(item, SigmaDetection))

    return any(check(detection) for detection in rule.detection.detections.values())


class RSigmaMatcher:
    """Match pySigma events with the in-process rsigma engine."""

    def __init__(
        self,
        collection: SigmaCollection,
        pipeline: ProcessingPipeline | None = None,
        max_workers: int | None = None,
        max_events_per_match: int | None = 100,
        max_correlation_state: int | None = 10_000,
        policy: SigmaPolicy | None = None,
        collect_errors: bool = False,
        max_correlation_groups: int | None = 100_000,
        *,
        logsource_mode: str = "strict",
        **correlation_options: Any,
    ) -> None:
        _check_limit("max_correlation_state", max_correlation_state)
        _check_limit("max_correlation_groups", max_correlation_groups)
        self.collect_errors = collect_errors
        self.errors: list[SigmaMatchError] = []
        self.policy = policy
        self._closed = False
        self._counter = 0
        self._high_water = 0
        self._engine: Any = None
        self._retained: OrderedDict[str, Event] = OrderedDict()
        self._rules = list(collection.rules)
        self._rule_by_key: dict[str, SigmaRule | SigmaCorrelationRule] = {}
        for rule in self._rules:
            key = str(rule.id) if rule.id is not None else rule.title
            self._rule_by_key[key] = rule
        self._has_keywords = any(
            isinstance(rule, SigmaRule) and _has_keyword_detection(rule) for rule in self._rules
        )
        correlations = [rule for rule in self._rules if isinstance(rule, SigmaCorrelationRule)]
        self._correlation_count = len(correlations)
        for rule in correlations:
            if (
                isinstance(rule.condition, SigmaCorrelationCondition)
                and max_correlation_state is not None
                and rule.condition.count > max_correlation_state
            ):
                configuration_error = SigmaConfigurationError(
                    f"correlation '{rule.title}' threshold {rule.condition.count} "
                    f"exceeds max_correlation_state {max_correlation_state}"
                )
                if collect_errors:
                    self.errors.append(SigmaMatchError(rule, configuration_error, "compile"))
                else:
                    raise configuration_error
        rules_collection = SigmaCollection(cast(list[Any], self._rules), resolve_references=False)
        backend = RSigmaBackend(processing_pipeline=pipeline, collect_errors=collect_errors)
        document = backend.convert(rules_collection)
        if collect_errors:
            for rule, error in backend.errors:
                self.errors.append(SigmaMatchError(rule, error, "compile"))
        self._backend = backend
        self._document = document
        config: dict[str, Any] = {
            "emit_detections": True,
            "correlation_event_mode": "refs",
            "clamp_future_timestamps": False,
            "max_correlation_events": (
                max_events_per_match if max_events_per_match is not None else 1_000_000
            ),
            "max_group_entries": (
                max_correlation_state if max_correlation_state is not None else 2**63 - 1
            ),
            "max_state_entries": (
                max_correlation_groups * max(1, len(correlations))
                if max_correlation_groups is not None
                else 2**63 - 1
            ),
        }
        config.update(correlation_options)
        self._max_correlation_events = config["max_correlation_events"]
        self._max_timespan = max((rule.timespan.seconds for rule in correlations), default=0)
        self._engine = rsigma.CorrelationEngine(
            config=config, logsource_mode=logsource_mode, workers=max_workers
        )
        try:
            self._engine.add_ir(json.dumps(document))
        except Exception as error:
            if not collect_errors:
                raise
            self._load_per_rule()

    def _load_per_rule(self) -> None:
        converted = self._backend._converted
        for rule in self._rules:
            cached = converted.get(id(rule))
            ir = cached[1] if cached is not None else None
            if ir is None:
                continue
            try:
                if isinstance(rule, SigmaCorrelationRule):
                    rules_ir: list[dict[str, Any]] = []
                    correlations_ir: list[dict[str, Any]] = []
                    for reference in rule.referenced_rules:
                        resolved = getattr(reference, "rule", None)
                        if isinstance(resolved, SigmaRule):
                            resolved_ir = converted.get(id(resolved))
                            if resolved_ir is not None and resolved_ir[1] is not None:
                                rules_ir.append(resolved_ir[1])
                        elif isinstance(resolved, SigmaCorrelationRule):
                            resolved_ir = converted.get(id(resolved))
                            if resolved_ir is not None and resolved_ir[1] is not None:
                                correlations_ir.append(resolved_ir[1])
                    document = single_document(rules_ir, [*correlations_ir, ir])
                else:
                    document = single_document([ir], [])
                self._engine.add_ir(json.dumps(document))
            except Exception as error:  # noqa: BLE001
                self.errors.append(SigmaMatchError(rule, error, "compile"))

    @property
    def rule_matchers(self) -> dict[str, dict[str, Any]]:
        if self._engine is None:
            return {}
        matchers: dict[str, dict[str, Any]] = {}
        for rule in self._engine.rules():
            key = rule.get("id") or rule.get("title")
            matchers[key] = rule
        return matchers

    @property
    def correlation_state_statistics(self) -> dict[str, int]:
        if self._engine is None:
            return {"correlations": 0, "groups": 0, "entries": 0}
        state = self._engine.export_state()
        correlations: set[str] = set()
        groups = 0
        entries = 0
        for tenant in state.get("tenants", []):
            for correlation, group_list in tenant.get("windows", {}).items():
                correlations.add(correlation)
                groups += len(group_list)
                for _group_key, value in group_list:
                    entries += _count_entries(value)
        return {
            "correlations": len(correlations),
            "groups": groups,
            "entries": entries,
        }

    def get_matchers(self, logsource: EventLogSource) -> list[SigmaRule]:
        if logsource.as_tuple() == (None, None, None):
            return []
        event_ls = SigmaLogSource(
            category=logsource.category,
            product=logsource.product,
            service=logsource.service,
        )
        return [
            rule
            for rule in self._rules
            if isinstance(rule, SigmaRule) and event_ls in rule.logsource
        ]

    def match(self, event: Event) -> list[SigmaMatch]:
        if self._closed:
            raise RuntimeError("matcher is closed")
        if not self.get_matchers(event.logsource):
            return []
        handle = self._next_handle()
        self._retain(handle, event)
        results = self._engine.process_batch(
            [self._event_data(event)],
            timestamps=[self._timestamp(event)],
            logsources=[self._logsource_dict(event.logsource)],
            event_ids=[handle],
        )
        return self._matches(results[0] if results else [], event)

    def bulk_match(self, events: Iterable[Event]) -> list[SigmaMatch]:
        if self._closed:
            raise RuntimeError("matcher is closed")
        batch = list(events)
        if not batch:
            return []
        selected: list[Event] = []
        data = []
        timestamps = []
        logsources = []
        handles = []
        for event in batch:
            if not self.get_matchers(event.logsource):
                continue
            handle = self._next_handle()
            self._retain(handle, event)
            selected.append(event)
            data.append(self._event_data(event))
            timestamps.append(self._timestamp(event))
            logsources.append(self._logsource_dict(event.logsource))
            handles.append(handle)
        if not selected:
            return []
        results = self._engine.process_batch(
            data, timestamps=timestamps, logsources=logsources, event_ids=handles
        )
        matches: list[SigmaMatch] = []
        for index, result_list in enumerate(results):
            matches.extend(self._matches(result_list, selected[index]))
        return matches

    def close(self) -> None:
        self._closed = True
        self._engine = None
        self._retained.clear()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _next_handle(self) -> str:
        self._counter += 1
        return str(self._counter)

    def _retain(self, handle: str, event: Event) -> None:
        if self._max_timespan <= 0 or self._correlation_count == 0:
            return
        timestamp = self._timestamp(event)
        self._high_water = max(self._high_water, timestamp)
        self._retained[handle] = event
        cutoff = self._high_water - self._max_timespan
        while self._retained:
            oldest_handle, oldest = next(iter(self._retained.items()))
            if self._timestamp(oldest) >= cutoff:
                break
            self._retained.pop(oldest_handle)
        limit = max(1, self._correlation_count) * self._max_correlation_events
        while len(self._retained) > limit:
            self._retained.popitem(last=False)

    def _timestamp(self, event: Event) -> int:
        timestamp = event.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        return math.floor(timestamp.timestamp())

    def _logsource_dict(self, logsource: EventLogSource) -> dict[str, Any]:
        return {
            "category": logsource.category,
            "product": logsource.product,
            "service": logsource.service,
        }

    def _event_data(self, event: Event) -> dict[str, Any]:
        data = dict(event.data)
        if self._has_keywords:
            data[_RAW_KEY] = event.get_raw()
        return data

    def _matches(self, results: list[dict[str, Any]], event: Event) -> list[SigmaMatch]:
        matches: list[SigmaMatch] = []
        for result in results:
            key: str = result.get("rule_id") or result.get("rule_title") or ""
            rule = self._rule_by_key.get(key)
            if rule is None:
                continue
            if "correlation_type" in result:
                events = []
                for reference in result.get("event_refs", []):
                    retained = self._retained.get(reference.get("id"))
                    if retained is not None:
                        events.append(retained)
                group_values: dict[str, Any] = {
                    field: None for field in (cast(SigmaCorrelationRule, rule).group_by or [])
                }
                for field, value in result.get("group_key", []):
                    group_values[field] = value
                matches.append(
                    SigmaMatch(
                        rule=rule,
                        events=events,
                        timestamp=event.timestamp,
                        group_values=group_values,
                    )
                )
            else:
                matches.append(SigmaMatch(rule=rule, events=[event], timestamp=event.timestamp))
        return matches
