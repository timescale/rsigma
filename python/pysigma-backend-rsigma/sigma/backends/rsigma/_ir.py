"""Pure functions that build rsigma IR dictionaries from pySigma objects."""

from __future__ import annotations

import math
import re
from datetime import date, datetime
from typing import Any
from uuid import UUID

from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaCorrelationCondition,
    SigmaCorrelationTimespan,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaFeatureNotSupportedByBackendError,
    SigmaValueError,
)
from sigma.types import (
    Placeholder,
    SigmaBool,
    SigmaCIDRExpression,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaString,
    SpecialChars,
)

from ._condition import And, CondNode, Ident, Not, Or, Selector, parse_condition

_RANDOM_FILTER = re.compile(r"^_filt_[a-z]{10}_")
_RANDOM_COND = re.compile(r"^_cond_[a-z]{10}$")

_UNITS = {
    "s": "Second",
    "m": "Minute",
    "h": "Hour",
    "d": "Day",
    "w": "Week",
    "M": "Month",
    "y": "Year",
}


def generated_name_map(detections: dict[str, Any], condition_strings: list[str]) -> dict[str, str]:
    """Map pySigma's random filter prefixes and condition names to numbered ones.

    Keys are either a ``_filt_<10 letters>_`` prefix or a full ``_cond_<10 letters>``
    name; ``rename`` applies them.
    """
    names = set(detections)
    mapping: dict[str, str] = {}
    counter = {"filt": 0, "cond": 0}

    def taken(candidate: str, kind: str) -> bool:
        if kind == "cond":
            return candidate in names
        return any(name.startswith(candidate) for name in names)

    def assign(text: str) -> None:
        filter_match = _RANDOM_FILTER.match(text)
        if filter_match is not None:
            key, kind = filter_match.group(0), "filt"
        elif _RANDOM_COND.match(text):
            key, kind = text, "cond"
        else:
            return
        if key in mapping:
            return
        while True:
            counter[kind] += 1
            candidate = f"_filt_{counter[kind]}_" if kind == "filt" else f"_cond_{counter[kind]}"
            if not taken(candidate, kind):
                mapping[key] = candidate
                return

    def scan(node: CondNode) -> None:
        if isinstance(node, Ident):
            assign(node.name)
        elif isinstance(node, Selector) and node.pattern is not None:
            assign(node.pattern)
        elif isinstance(node, Not):
            scan(node.arg)
        elif isinstance(node, (And, Or)):
            for arg in node.args:
                scan(arg)

    for text in condition_strings:
        scan(parse_condition(text))
    for name in sorted(names):
        assign(name)
    return mapping


def rename(name: str, mapping: dict[str, str]) -> str:
    filter_match = _RANDOM_FILTER.match(name)
    if filter_match is not None and filter_match.group(0) in mapping:
        prefix = filter_match.group(0)
        return mapping[prefix] + name[len(prefix) :]
    return mapping.get(name, name)


def condition_ir(node: CondNode, mapping: dict[str, str]) -> dict[str, Any]:
    if isinstance(node, Ident):
        return {"Detection": rename(node.name, mapping)}
    if isinstance(node, Selector):
        if node.quantifier in ("any", 1):
            quantifier: Any = "Any"
        elif node.quantifier == "all":
            quantifier = "All"
        else:
            quantifier = {"Count": node.quantifier}
        pattern: Any = (
            "Them" if node.pattern is None else {"Pattern": rename(node.pattern, mapping)}
        )
        return {"Selector": {"quantifier": quantifier, "pattern": pattern}}
    if isinstance(node, Not):
        return {"Not": condition_ir(node.arg, mapping)}
    if isinstance(node, And):
        return {"And": [condition_ir(arg, mapping) for arg in node.args]}
    if isinstance(node, Or):
        return {"Or": [condition_ir(arg, mapping) for arg in node.args]}
    raise SigmaValueError(f"unknown condition node {node!r}")


def pattern_parts(value: SigmaString) -> list[Any]:
    parts: list[Any] = []
    for part in value.iter_parts():
        if isinstance(part, str):
            if parts and isinstance(parts[-1], dict) and "Literal" in parts[-1]:
                parts[-1]["Literal"] += part
            else:
                parts.append({"Literal": part})
        elif part == SpecialChars.WILDCARD_MULTI:
            parts.append("WildcardMulti")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append("WildcardSingle")
        elif isinstance(part, Placeholder):
            parts.append({"Placeholder": part.name})
        else:
            raise SigmaValueError(f"unsupported string part {part!r}")
    return parts


def _strip_outer(parts: list[Any]) -> tuple[str, list[Any]]:
    leading = bool(parts) and parts[0] == "WildcardMulti"
    trailing = bool(parts) and parts[-1] == "WildcardMulti"
    if leading:
        parts = parts[1:]
    if trailing:
        parts = parts[:-1]
    if leading and trailing:
        return "Contains", parts
    if trailing:
        return "StartsWith", parts
    if leading:
        return "EndsWith", parts
    return "Exact", parts


def str_matcher(value: SigmaString, case_insensitive: bool = True) -> dict[str, Any]:
    parts = pattern_parts(value)
    op, parts = _strip_outer(parts)
    has_placeholder = any(isinstance(part, dict) and "Placeholder" in part for part in parts)
    if has_placeholder:
        if any(part in ("WildcardMulti", "WildcardSingle") for part in parts):
            raise SigmaFeatureNotSupportedByBackendError(
                "expand placeholders cannot be combined with wildcards"
            )
        return {
            "Expand": {
                "template": parts,
                "op": op,
                "case_insensitive": case_insensitive,
            }
        }
    return {
        "Str": {
            "op": op,
            "pattern": {"parts": parts},
            "case_insensitive": case_insensitive,
        }
    }


def keyword_matcher(value: Any) -> Any:
    if isinstance(value, SigmaString):
        return {
            "Str": {
                "op": "Contains",
                "pattern": {"parts": pattern_parts(value)},
                "case_insensitive": True,
            }
        }
    if isinstance(value, SigmaNumber):
        return {"NumericEq": number_ir(value)}
    if isinstance(value, SigmaBool):
        word = "true" if value.boolean else "false"
        return {
            "Str": {
                "op": "Contains",
                "pattern": {"parts": [{"Literal": word}]},
                "case_insensitive": True,
            }
        }
    if isinstance(value, SigmaNull):
        return "Null"
    if isinstance(value, SigmaExpansion):
        return {"AnyOf": [keyword_matcher(item) for item in value.values]}
    if isinstance(value, SigmaCIDRExpression):
        raise SigmaValueError("CIDR values can't appear as standalone value without a field name.")
    raise SigmaValueError(f"unsupported keyword value {value!r}")


def query_expression_matcher(expression: SigmaQueryExpression) -> dict[str, Any]:
    return {
        "Expand": {
            "template": [{"Placeholder": expression.id}],
            "op": "Exact",
            "case_insensitive": True,
        }
    }


def number_ir(value: SigmaNumber) -> dict[str, Any]:
    number = value.number
    if isinstance(number, int):
        if not -(2**63) <= number < 2**63:
            raise SigmaValueError(f"integer {number} is outside the i64 range")
        return {"Literal": {"Integer": number}}
    if math.isnan(number) or math.isinf(number):
        raise SigmaValueError(f"number {number!r} is not finite")
    return {"Literal": {"Float": float(number)}}


def metadata_ir(rule: Any) -> dict[str, Any]:
    related = []
    if rule.related is not None:
        for item in rule.related.related:
            related.append({"id": str(item.id), "relation_type": item.type.name.lower()})
    return {
        "title": rule.title,
        "id": str(rule.id) if rule.id is not None else None,
        "name": rule.name,
        "description": rule.description,
        "author": rule.author,
        "license": rule.license,
        "level": rule.level.name.lower() if rule.level is not None else None,
        "status": rule.status.name.lower() if rule.status is not None else None,
        "date": rule.date.isoformat() if rule.date is not None else None,
        "modified": rule.modified.isoformat() if rule.modified is not None else None,
        "tags": [str(tag) for tag in rule.tags],
        "references": list(rule.references),
        "falsepositives": list(rule.falsepositives),
        "fields": list(rule.fields),
        "related": related,
        "taxonomy": None if rule.taxonomy == "sigma" else rule.taxonomy,
        "scope": list(rule.scope or []),
        "custom_attributes": {
            str(key): json_value(value, str(key))
            for key, value in rule.custom_attributes.items()
            if key != "sigma-version"
        },
        "schema_affinity": None,
    }


def logsource_ir(logsource: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "category": logsource.category,
        "product": logsource.product,
        "service": logsource.service,
        "definition": logsource.definition,
    }
    for key, custom_value in (logsource.custom_attributes or {}).items():
        if not isinstance(custom_value, str):
            raise SigmaValueError(f"logsource custom attribute '{key}' must be a string")
        result.setdefault(str(key), custom_value)
    return result


def json_value(value: Any, key: str) -> Any:
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise SigmaValueError(f"custom attribute '{key}' is not a finite number")
        return value
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, list):
        return [json_value(item, key) for item in value]
    if isinstance(value, dict):
        return {str(k): json_value(v, key) for k, v in value.items()}
    raise SigmaValueError(f"custom attribute '{key}' is not JSON-serializable")


def ref_string(reference: str) -> str:
    try:
        return str(UUID(reference))
    except (ValueError, AttributeError, TypeError):
        return str(reference)


def timespan_ir(timespan: SigmaCorrelationTimespan) -> dict[str, Any]:
    return {
        "count": timespan.count,
        "unit": _UNITS[timespan.unit],
        "seconds": timespan.seconds,
        "original": timespan.spec,
    }


def window_and_gap(rule: Any) -> tuple[str, dict[str, Any] | None]:
    attributes = rule.custom_attributes
    correlation = attributes.get("correlation")
    section = correlation if isinstance(correlation, dict) else {}
    window = attributes.get("rsigma.window", section.get("window", "sliding"))
    gap = attributes.get("rsigma.gap", section.get("gap"))
    if not isinstance(window, str):
        raise SigmaValueError("'rsigma.window' must be a string: sliding, tumbling, or session")
    if window not in ("sliding", "tumbling", "session"):
        raise SigmaValueError(
            f"Unknown window mode: {window} (expected sliding, tumbling, or session)"
        )
    gap_timespan = SigmaCorrelationTimespan(gap) if gap is not None else None
    if window == "session" and gap_timespan is None:
        raise SigmaValueError("window: session requires a gap (gap: or rsigma.gap:, e.g. 5m)")
    if window != "session":
        return window, None
    return window, timespan_ir(gap_timespan) if gap_timespan is not None else None


def correlation_condition_ir(condition: Any) -> dict[str, Any]:
    if isinstance(condition, SigmaExtendedCorrelationCondition):
        return {"Extended": _extended(condition.parsed)}
    if isinstance(condition, SigmaCorrelationCondition):
        op = {
            "LT": "Lt",
            "LTE": "Lte",
            "GT": "Gt",
            "GTE": "Gte",
            "EQ": "Eq",
            "NEQ": "Neq",
        }[condition.op.name]
        count = condition.count
        if isinstance(count, float) and count.is_integer():
            count = int(count)
        if not isinstance(count, int) or count < 0:
            raise SigmaValueError(
                f"correlation threshold count must be a non-negative integer, got {condition.count!r}"
            )
        field = condition.fieldref
        if isinstance(field, str):
            field = [field]
        return {
            "Threshold": {
                "predicates": [[op, count]],
                "field": field,
                "percentile": condition.percentile,
            }
        }
    raise SigmaValueError(f"unknown correlation condition {condition!r}")


def _extended(node: Any) -> dict[str, Any]:
    if isinstance(node, CorrelationConditionAND):
        args: list[dict[str, Any]] = []
        for arg in node.args:
            value = _extended(arg)
            if "And" in value:
                args.extend(value["And"])
            else:
                args.append(value)
        return {"And": args}
    if isinstance(node, CorrelationConditionOR):
        args = []
        for arg in node.args:
            value = _extended(arg)
            if "Or" in value:
                args.extend(value["Or"])
            else:
                args.append(value)
        return {"Or": args}
    if isinstance(node, CorrelationConditionNOT):
        return {"Not": _extended(node.args[0])}
    if isinstance(node, SigmaRuleReference):
        return {"Identifier": node.reference}
    raise SigmaValueError(f"unknown extended correlation condition {node!r}")


def pipeline_state_attribute(state: dict[str, Any]) -> dict[str, Any]:
    return {str(key): json_value(value, str(key)) for key, value in state.items()}
