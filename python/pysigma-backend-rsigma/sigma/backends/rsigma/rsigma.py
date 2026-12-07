"""A pySigma backend that emits rsigma IR documents."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, ClassVar, cast

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import Backend
from sigma.conversion.state import ConversionState
from sigma.correlations import (
    SigmaCorrelationRule,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaConditionError,
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaValueError,
)
from sigma.modifiers import SigmaCaseSensitiveModifier
from sigma.rule import SigmaRule
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SigmaTimestampPart,
)

from ._arrays import (
    escape_brackets,
    parse_field_path,
    wrap_array_scopes,
)
from ._condition import And, CondNode, Ident, Not, Or, Selector, parse_condition
from ._document import (
    IR_DOCUMENT_FORMAT,
    IR_SCHEMA_VERSION,
    canonical_text,
    merge_documents,
    single_document,
)
from ._ir import (
    condition_ir,
    correlation_condition_ir,
    generated_name_map,
    keyword_matcher,
    logsource_ir,
    metadata_ir,
    number_ir,
    pipeline_state_attribute,
    query_expression_matcher,
    ref_string,
    rename,
    str_matcher,
    timespan_ir,
    window_and_gap,
)
from ._selectors import name_is_visible, resolve_selector
from ._version import array_matching_enabled, resolve_major


class RSigmaBackend(Backend):
    name = "rsigma IR"
    identifier = "rsigma"
    formats: ClassVar[dict[str, str]] = {
        "default": "rsigma IR JSON document",
        "text": "One canonical IR JSON document per rule as text, for query postprocessing and string finalizers",
    }
    requires_pipeline = False
    correlation_methods: ClassVar[dict[str, str]] = {
        "default": "Evaluated by the rsigma correlation engine"
    }
    explicit_not_exists_expression = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._converted: dict[int, tuple[Any, dict[str, Any] | None]] = {}
        self._failed: dict[int, tuple[Any, SigmaError]] = {}
        self._origins: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}

    def init_processing_pipeline(self, output_format: str | None = None) -> None:
        super().init_processing_pipeline(output_format)
        self._converted = {}
        self._failed = {}
        self._origins = {}

    # ── Rule conversion ─────────────────────────────────────────────────

    def _ensure_pipeline(self, output_format: str | None) -> None:
        if not hasattr(self, "last_processing_pipeline") or self.last_processing_pipeline is None:
            self.init_processing_pipeline(output_format)

    def _cached_failure(self, rule: SigmaRule | SigmaCorrelationRule) -> bool:
        failure = self._failed.get(id(rule))
        if failure is None:
            return False
        if self.collect_errors:
            return True
        raise failure[1]

    def _record_failure(
        self, rule: SigmaRule | SigmaCorrelationRule, error: SigmaError
    ) -> list[Any]:
        self._failed[id(rule)] = (rule, error)
        if self.collect_errors:
            self.errors.append((cast(SigmaRule, rule), error))
            return []
        raise error

    def convert_rule(
        self,
        rule: SigmaRule,
        output_format: str | None = None,
        callback: Callable[..., Any] | None = None,
    ) -> list[Any]:
        self._ensure_pipeline(output_format)
        if self._cached_failure(rule):
            return []
        key = id(rule)
        if key in self._converted:
            return rule.get_conversion_result() if rule._output else []
        try:
            self.last_processing_pipeline.apply(rule)
            ir = self._rule_ir(rule)
            self._converted[key] = (rule, ir)
            state = ConversionState(processing_state=dict(self.last_processing_pipeline.state))
            doc = (
                None
                if ir is None
                else self.finalize_query(rule, ir, 0, state, output_format or self.default_format)
            )
            if callback is not None:
                cond = (
                    rule.detection.parsed_condition[0] if rule.detection.parsed_condition else None
                )
                doc = callback(rule, output_format, 0, cond, doc)
            rule.set_conversion_result([doc] if doc is not None else [])
            rule.set_conversion_states([state])
            return [doc] if doc is not None and rule._output else []
        except SigmaError as error:
            return self._record_failure(rule, error)
        except Exception as error:
            message = f" (while converting rule {rule.source})"
            if len(error.args) > 1:
                error.args = (str(error.args[0]) + message,) + error.args[1:]
            else:
                error.args = (str(error.args[0]) + message,)
            raise

    def convert_correlation_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str | None = None,
        callback: Callable[..., Any] | None = None,
    ) -> list[Any]:
        self._ensure_pipeline(output_format)
        if self._cached_failure(rule):
            return []
        if id(rule) in self._converted:
            return rule.get_conversion_result() if rule._output else []
        try:
            for reference in rule.referenced_rules:
                resolved = getattr(reference, "rule", None)
                if isinstance(resolved, SigmaRule):
                    self.convert_rule(resolved, output_format)
                elif isinstance(resolved, SigmaCorrelationRule):
                    self.convert_correlation_rule(resolved, output_format, method)
                if resolved is not None:
                    self._referenced_ir(rule, resolved)
            return super().convert_correlation_rule(rule, output_format, method, callback)
        except SigmaError as error:
            return self._record_failure(rule, error)

    def _referenced_ir(
        self, correlation: SigmaCorrelationRule, resolved: SigmaRule | SigmaCorrelationRule
    ) -> dict[str, Any]:
        if id(resolved) in self._failed:
            reason = "failed to convert"
        else:
            cached = self._converted.get(id(resolved))
            if cached is not None and cached[1] is not None:
                return cached[1]
            reason = "was fully pruned"
        raise SigmaConversionError(
            correlation,
            correlation.source,
            f"correlation '{correlation.title}' references rule '{resolved.title}', which {reason}",
        )

    # ── Condition conversion ────────────────────────────────────────────

    def convert_condition(self, cond: Any, state: ConversionState) -> Any:
        if isinstance(cond, ConditionAND):
            return self.convert_condition_and(cond, state)
        if isinstance(cond, ConditionOR):
            return self.convert_condition_or(cond, state)
        if isinstance(cond, ConditionNOT):
            return self.convert_condition_not(cond, state)
        if isinstance(cond, ConditionFieldEqualsValueExpression):
            return self.convert_condition_field_eq_val(cond, state)
        if isinstance(cond, ConditionValueExpression):
            return self.convert_condition_val(cond, state)
        if cond is None:
            return None
        raise SigmaValueError(f"unknown condition {cond!r}")

    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> Any:
        return {"AnyOf": [self.convert_condition(arg, state) for arg in cond.args]}

    def convert_condition_or(self, cond: ConditionOR, state: ConversionState) -> Any:
        """pySigma reaches this only for expansions, whose leaves share one field."""
        return {"AnyOf": [self.convert_condition(arg, state) for arg in cond.args]}

    def convert_condition_and(self, cond: ConditionAND, state: ConversionState) -> Any:
        return {"AllOf": [self.convert_condition(arg, state) for arg in cond.args]}

    def convert_condition_not(self, cond: ConditionNOT, state: ConversionState) -> Any:
        return {"Not": self.convert_condition(cond.args[0], state)}

    def convert_condition_field_eq_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_timestamp_part(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_eq_val_null(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, getattr(cond, "parent", None))

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return {"Exists": True}

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return {"Exists": False}

    def convert_condition_field_eq_query_expr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        return query_expression_matcher(cast(SigmaQueryExpression, cond.value))

    def convert_condition_val(self, cond: ConditionValueExpression, state: ConversionState) -> Any:
        if isinstance(cond.value, SigmaExpansion):
            return {"AnyOf": [keyword_matcher(item) for item in cond.value.values]}
        if isinstance(cond.value, SigmaNull):
            return "Null"
        if isinstance(cond.value, SigmaBool):
            raise SigmaValueError(
                "Boolean values can't appear as standalone value without a field name."
            )
        if isinstance(cond.value, SigmaCIDRExpression):
            raise SigmaValueError(
                "CIDR values can't appear as standalone value without a field name."
            )
        if isinstance(cond.value, SigmaQueryExpression):
            return query_expression_matcher(cond.value)
        if isinstance(cond.value, SigmaRegularExpression):
            return self._value_matcher(cond.value, None)
        return keyword_matcher(cond.value)

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        return keyword_matcher(cond.value)

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        return keyword_matcher(cond.value)

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        return self._value_matcher(cond.value, None)

    def convert_condition_query_expr(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        return query_expression_matcher(cast(SigmaQueryExpression, cond.value))

    # ── Correlation conversion ──────────────────────────────────────────

    def convert_correlation_event_count_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_value_count_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_temporal_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_temporal_ordered_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_extended_temporal_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_extended_temporal_ordered_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_value_sum_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_value_avg_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_value_percentile_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    def convert_correlation_value_median_rule(
        self, rule: SigmaCorrelationRule, output_format: str | None = None, method: str = "default"
    ) -> list[Any]:
        return [self._correlation_ir(rule)]

    # ── Finalization ────────────────────────────────────────────────────

    def finalize_query(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: Any,
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> Any:
        if output_format == "text":
            result = self.finalize_query_text(rule, query, index, state)
        else:
            result = self.finalize_query_default(rule, query, index, state)
        postprocess = self.last_processing_pipeline.postprocess_query
        items = self.last_processing_pipeline.postprocessing_items
        if not items:
            return result
        text = result if isinstance(result, str) else canonical_text(result)
        text = postprocess(rule, text)
        if output_format == "text":
            return text
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            raise SigmaConversionError(
                rule,
                rule.source,
                f"query postprocessing turned the IR document of rule '{rule.title}' "
                "into text that is not an IR document; use -f text to keep the postprocessed text",
            ) from None
        if (
            decoded.get("format") != IR_DOCUMENT_FORMAT
            or decoded.get("ir_schema_version") != IR_SCHEMA_VERSION
        ):
            raise SigmaConversionError(
                rule,
                rule.source,
                f"query postprocessing turned the IR document of rule '{rule.title}' "
                "into text that is not an IR document; use -f text to keep the postprocessed text",
            )
        self._record_origins(result, decoded)
        return decoded

    def _record_origins(self, original: dict[str, Any], decoded: dict[str, Any]) -> None:
        """Remember which cached IR dict each decoded entry came from, for deduplication."""
        for section in ("rules", "correlations"):
            before = original[section]
            after = decoded.get(section)
            if not isinstance(after, list) or len(after) != len(before):
                continue
            for cached, entry in zip(before, after, strict=True):
                if isinstance(entry, dict):
                    self._origins[id(entry)] = (entry, cached)

    def _identity(self, entry: dict[str, Any]) -> int:
        origin = self._origins.get(id(entry))
        return id(origin[1]) if origin is not None else id(entry)

    def finalize_query_default(
        self, rule: SigmaRule | SigmaCorrelationRule, query: Any, index: int, state: ConversionState
    ) -> Any:
        if not isinstance(rule, SigmaCorrelationRule):
            return single_document([query], [])
        rules: list[dict[str, Any]] = []
        correlations: list[dict[str, Any]] = []
        seen: set[int] = set()

        def add(correlation: SigmaCorrelationRule, reference: SigmaRuleReference) -> None:
            resolved = getattr(reference, "rule", None)
            if not isinstance(resolved, (SigmaRule, SigmaCorrelationRule)):
                return
            ir = self._referenced_ir(correlation, resolved)
            if id(ir) in seen:
                return
            seen.add(id(ir))
            if isinstance(resolved, SigmaRule):
                rules.append(ir)
                return
            correlations.append(ir)
            for item in resolved.referenced_rules:
                add(resolved, item)

        for reference in rule.referenced_rules:
            add(rule, reference)
        correlations.append(query)
        return single_document(rules, correlations)

    def finalize_query_text(
        self, rule: SigmaRule | SigmaCorrelationRule, query: Any, index: int, state: ConversionState
    ) -> Any:
        return canonical_text(self.finalize_query_default(rule, query, index, state))

    def finalize_output_default(self, queries: list[Any]) -> Any:
        documents = [query for query in queries if isinstance(query, dict)]
        if not documents:
            return documents
        if self.last_processing_pipeline.finalizers:
            return documents
        return merge_documents(documents, self._identity)

    def finalize_output_text(self, queries: list[Any]) -> Any:
        return list(queries)

    def finalize(self, queries: list[Any], output_format: str) -> Any:
        if output_format == "text":
            output = self.finalize_output_text(queries)
        else:
            output = self.finalize_output_default(queries)
        return self.last_processing_pipeline.finalize(output)

    # ── Rule IR ─────────────────────────────────────────────────────────

    def _sigma_version(self, rule: Any) -> int | None:
        value = rule.custom_attributes.get("sigma-version")
        if value is None:
            return None
        try:
            return resolve_major(value)
        except ValueError as error:
            raise SigmaValueError(str(error)) from None

    def _pipeline_state(self, metadata: dict[str, Any]) -> None:
        state = self.last_processing_pipeline.state
        if not state:
            return
        attributes = metadata["custom_attributes"]
        existing = attributes.get("rsigma.pipeline_state")
        if existing is not None and not isinstance(existing, dict):
            raise SigmaValueError(
                "rsigma.pipeline_state must be a mapping of state keys, "
                f"found {type(existing).__name__}"
            )
        merged = pipeline_state_attribute(state)
        if isinstance(existing, dict):
            merged.update(existing)
        attributes["rsigma.pipeline_state"] = merged

    def _rule_ir(self, rule: SigmaRule) -> dict[str, Any] | None:
        sigma_version = self._sigma_version(rule)
        detections = rule.detection.detections
        conditions = [condition.condition for condition in rule.detection.parsed_condition]
        nodes = [parse_condition(text) for text in conditions]
        for node in nodes:
            self._check_references(node, list(detections))
        mapping = generated_name_map(detections, conditions)
        detection_ir: dict[str, Any] = {}
        pruned_names: set[str] = set()
        for name, detection in detections.items():
            value = self._detection_ir(detection, sigma_version)
            if value is None:
                pruned_names.add(name)
            else:
                detection_ir[rename(name, mapping)] = value
        conditions_ir: list[dict[str, Any]] = []
        for node in nodes:
            pruned = self._prune(node, set(detections) - pruned_names)
            if pruned is not None:
                conditions_ir.append(condition_ir(pruned, mapping))
        if not conditions_ir:
            return None
        metadata = metadata_ir(rule)
        self._pipeline_state(metadata)
        return {
            "metadata": metadata,
            "logsource": logsource_ir(rule.logsource),
            "sigma_version": sigma_version,
            "detections": {key: detection_ir[key] for key in sorted(detection_ir)},
            "conditions": conditions_ir,
        }

    def _check_references(self, node: CondNode, names: list[str]) -> None:
        if isinstance(node, Ident):
            if node.name not in names:
                raise SigmaConditionError(
                    f"condition references unknown detection identifier '{node.name}'"
                )
        elif isinstance(node, Selector):
            resolve_selector(node, names)
        elif isinstance(node, Not):
            self._check_references(node.arg, names)
        elif isinstance(node, (And, Or)):
            for arg in node.args:
                self._check_references(arg, names)

    def _prune(self, node: CondNode, kept: set[str]) -> CondNode | None:
        if isinstance(node, Ident):
            return node if node.name in kept else None
        if isinstance(node, Selector):
            if node.pattern is None:
                if any(not name.startswith("_") for name in kept):
                    return node
                return None
            if any(name_is_visible(node.pattern, name) for name in kept):
                return node
            return None
        if isinstance(node, Not):
            inner = self._prune(node.arg, kept)
            return None if inner is None else Not(inner)
        if isinstance(node, And):
            args = [self._prune(arg, kept) for arg in node.args]
            survivors = [arg for arg in args if arg is not None]
            if not survivors:
                return None
            return survivors[0] if len(survivors) == 1 else And(tuple(survivors))
        if isinstance(node, Or):
            args = [self._prune(arg, kept) for arg in node.args]
            survivors = [arg for arg in args if arg is not None]
            if not survivors:
                return None
            return survivors[0] if len(survivors) == 1 else Or(tuple(survivors))
        return node

    def _detection_ir(
        self, detection: SigmaDetection, sigma_version: int | None
    ) -> dict[str, Any] | None:
        items = detection.detection_items
        if (
            len(items) == 1
            and isinstance(items[0], SigmaDetectionItem)
            and items[0].field is None
            and not items[0].modifiers
        ):
            matchers = [keyword_matcher(value) for value in items[0].value]
            if not matchers:
                matcher: Any = "Null"
            elif len(matchers) == 1:
                matcher = matchers[0]
            else:
                matcher = {"AnyOf": matchers}
            return {"Keywords": matcher}

        state = ConversionState()
        parts: list[dict[str, Any]] = []
        run: list[dict[str, Any]] = []
        blocks: list[dict[str, Any]] = []
        item_linking = detection.item_linking

        def flush() -> None:
            if run:
                parts.append({"AllOf": list(run)})
                run.clear()

        for item in items:
            if isinstance(item, SigmaDetection):
                flush()
                nested = self._detection_ir(item, sigma_version)
                if nested is not None:
                    parts.append(nested)
                    blocks.append(nested)
                continue
            value = self._item_ir(item, sigma_version, state)
            if value is None:
                continue
            if "ArrayMatch" in value:
                flush()
                parts.append(value)
                blocks.append(value)
            else:
                run.append(value)
        flush()

        if item_linking is ConditionAND:
            if not blocks:
                return (
                    {"AllOf": [entry for part in parts for entry in part["AllOf"]]}
                    if parts
                    else None
                )
            if len(parts) == 1:
                return parts[0]
            return {"And": parts}
        values: list[dict[str, Any]] = []
        for part in parts:
            if "AllOf" in part:
                values.extend({"AllOf": [item]} for item in part["AllOf"])
            else:
                values.append(part)
        if not values:
            return None
        return {"AnyOf": values}

    def _item_ir(
        self, item: SigmaDetectionItem, sigma_version: int | None, state: ConversionState
    ) -> dict[str, Any] | None:
        field = item.field
        if field is None:
            matchers = [self._leaf_matcher(item, value, state) for value in item.value]
            if not matchers:
                matcher: Any = "Null"
            elif len(matchers) == 1:
                matcher = matchers[0]
            elif item.value_linking is ConditionAND:
                matcher = self._flatten_matcher({"AllOf": matchers})
            else:
                matcher = self._flatten_matcher({"AnyOf": matchers})
            if item.negated:
                matcher = {"Not": matcher}
            return {"field": None, "matcher": matcher, "exists": None}

        major = sigma_version if sigma_version is not None else 2
        array_match = False
        if array_matching_enabled(major):
            segments = parse_field_path(field)
            array_match = any(segment.quantifier is not None for segment in segments)
        else:
            segments = []
            field = escape_brackets(field)

        if any(isinstance(value, SigmaExists) for value in item.value):
            exists_value = next(value for value in item.value if isinstance(value, SigmaExists))
            exists = bool(exists_value.exists)
            if item.negated:
                exists = not exists
            entry: dict[str, Any] = {
                "field": field,
                "matcher": {"Exists": exists},
                "exists": exists,
            }
            if array_match:
                return wrap_array_scopes(segments, entry)
            return entry

        matchers = [self._leaf_matcher(item, value, state) for value in item.value]
        # rsigma raises a value list to one detection item with one modifier,
        # so a list mixing string ops is spelled with wildcards instead. A list
        # with one op keeps it, which keeps rsigma's substring matching.
        if (
            len(matchers) > 1
            and all(isinstance(value, dict) and "Str" in value for value in matchers)
            and len({value["Str"]["op"] for value in matchers}) > 1
        ):
            for value in matchers:
                string = value["Str"]
                parts = string["pattern"]["parts"]
                if string["op"] == "Contains":
                    parts = ["WildcardMulti", *parts, "WildcardMulti"]
                elif string["op"] == "StartsWith":
                    parts = [*parts, "WildcardMulti"]
                elif string["op"] == "EndsWith":
                    parts = ["WildcardMulti", *parts]
                string["op"] = "Exact"
                string["pattern"]["parts"] = parts
        if not matchers:
            matcher = "Null"
        elif len(matchers) == 1:
            matcher = matchers[0]
        elif item.value_linking is ConditionAND:
            matcher = self._flatten_matcher({"AllOf": matchers})
        else:
            matcher = self._flatten_matcher({"AnyOf": matchers})
        if item.negated:
            matcher = {"Not": matcher}
        entry = {"field": field, "matcher": matcher, "exists": None}
        if array_match:
            return wrap_array_scopes(segments, entry)
        return entry

    def _leaf_matcher(self, item: SigmaDetectionItem, value: Any, state: ConversionState) -> Any:
        if item.field is None:
            if not item.modifiers:
                return self.convert_condition_val(ConditionValueExpression(value), state)
            if isinstance(value, SigmaBool):
                word = "true" if value.boolean else "false"
                return {
                    "Str": {
                        "op": "Exact",
                        "pattern": {"parts": [{"Literal": word}]},
                        "case_insensitive": True,
                    }
                }
            return self._value_matcher(value, item)
        field_cond = ConditionFieldEqualsValueExpression(item.field, value)
        field_cond.parent = item
        return self.convert_condition_field_eq_val(field_cond, state)

    def _flatten_matcher(self, matcher: Any) -> Any:
        if not isinstance(matcher, dict):
            return matcher
        for key in ("AnyOf", "AllOf"):
            if key in matcher:
                values: list[Any] = []
                for item in matcher[key]:
                    item = self._flatten_matcher(item)
                    if isinstance(item, dict) and key in item:
                        values.extend(item[key])
                    else:
                        values.append(item)
                if len(values) == 1:
                    return values[0]
                return {key: values}
        return {key: self._flatten_matcher(value) for key, value in matcher.items()}

    def _value_matcher(self, value: Any, item: SigmaDetectionItem | None) -> Any:
        cased = isinstance(value, SigmaCasedString) or (
            item is not None and SigmaCaseSensitiveModifier in item.modifiers
        )
        if isinstance(value, SigmaTimestampPart):
            return {
                "TimestampPart": {
                    "part": value.timestamp_part.name.capitalize(),
                    "inner": {"NumericEq": number_ir(value)},
                }
            }
        if isinstance(value, SigmaCasedString):
            return str_matcher(value, case_insensitive=False)
        if isinstance(value, SigmaString):
            return str_matcher(value, case_insensitive=not cased)
        if isinstance(value, SigmaNumber):
            return {"NumericEq": number_ir(value)}
        if isinstance(value, SigmaBool):
            return {"BoolEq": value.boolean}
        if isinstance(value, SigmaNull):
            return "Null"
        if isinstance(value, SigmaExists):
            return {"Exists": bool(value.exists)}
        if isinstance(value, SigmaRegularExpression):
            if value.regexp.contains_placeholder():
                raise SigmaFeatureNotSupportedByBackendError(
                    "placeholders cannot be used inside regular expressions"
                )
            flags = value.flags
            return {
                "Regex": {
                    "pattern": str(value.regexp),
                    "case_insensitive": SigmaRegularExpressionFlag.IGNORECASE in flags,
                    "multiline": SigmaRegularExpressionFlag.MULTILINE in flags,
                    "dotall": SigmaRegularExpressionFlag.DOTALL in flags,
                    "cased": cased,
                }
            }
        if isinstance(value, SigmaCIDRExpression):
            return {"Cidr": {"network": value.cidr}}
        if isinstance(value, SigmaCompareExpression):
            op = {
                CompareOperators.LT: "NumericLt",
                CompareOperators.LTE: "NumericLte",
                CompareOperators.GT: "NumericGt",
                CompareOperators.GTE: "NumericGte",
                CompareOperators.NEQ: "NumericEq",
            }[value.op]
            inner = {op: number_ir(value.number)}
            return {"Not": inner} if value.op == CompareOperators.NEQ else inner
        if isinstance(value, SigmaFieldReference):
            op = "Exact"
            if value.starts_with and value.ends_with:
                op = "Contains"
            elif value.starts_with:
                op = "StartsWith"
            elif value.ends_with:
                op = "EndsWith"
            return {
                "FieldRef": {
                    "field": value.field,
                    "op": op,
                    "case_insensitive": not value.cased,
                }
            }
        if isinstance(value, SigmaQueryExpression):
            return query_expression_matcher(value)
        if isinstance(value, SigmaExpansion):
            return self._flatten_matcher(
                {"AnyOf": [self._value_matcher(expanded, None) for expanded in value.values]}
            )
        raise SigmaFeatureNotSupportedByBackendError(f"unsupported value {value!r}")

    # ── Correlation IR ──────────────────────────────────────────────────

    def _correlation_ir(self, rule: SigmaCorrelationRule) -> dict[str, Any]:
        sigma_version = self._sigma_version(rule)
        window, gap = window_and_gap(rule)
        references = list(rule.referenced_rules)
        metadata = metadata_ir(rule)
        metadata["custom_attributes"].pop("correlation", None)
        if window != "session":
            metadata["custom_attributes"].pop("rsigma.gap", None)
        self._pipeline_state(metadata)
        aliases = []
        for alias in rule.aliases.aliases.values():
            aliases.append(
                {
                    "alias": alias.alias,
                    "mapping": {
                        ref_string(reference.reference): field
                        for reference, field in alias.mapping.items()
                    },
                }
            )
        ir = {
            "metadata": metadata,
            "sigma_version": sigma_version,
            "correlation_type": rule.type.name.lower(),
            "rules": [ref_string(reference.reference) for reference in references],
            "group_by": list(rule.group_by or []),
            "timespan": timespan_ir(rule.timespan),
            "window": window,
            "gap": gap,
            "condition": correlation_condition_ir(rule.condition),
            "aliases": aliases,
            "generate": rule.generate,
        }
        self._converted[id(rule)] = (rule, ir)
        return ir
