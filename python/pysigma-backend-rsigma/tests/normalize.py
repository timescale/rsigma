"""Canonicalize IR documents for parity comparisons."""

from __future__ import annotations

from typing import Any


def normalize(document: dict[str, Any]) -> dict[str, Any]:
    document = dict(document)
    document.pop("producer", None)
    document["rules"] = [_normalize_rule(rule) for rule in document.get("rules", [])]
    document["correlations"] = [
        _normalize_correlation(correlation) for correlation in document.get("correlations", [])
    ]
    return document


def _normalize_rule(rule: dict[str, Any]) -> dict[str, Any]:
    rule = dict(rule)
    rule["detections"] = {
        name: _normalize_detection(value) for name, value in rule.get("detections", {}).items()
    }
    metadata = dict(rule.get("metadata", {}))
    for key in ("date", "modified"):
        value = metadata.get(key)
        if isinstance(value, str):
            metadata[key] = value[:10]
    rule["metadata"] = metadata
    return rule


def _normalize_correlation(correlation: dict[str, Any]) -> dict[str, Any]:
    correlation = dict(correlation)
    metadata = dict(correlation.get("metadata", {}))
    for key in ("date", "modified"):
        value = metadata.get(key)
        if isinstance(value, str):
            metadata[key] = value[:10]
    correlation["metadata"] = metadata
    return correlation


def _normalize_detection(value: Any) -> Any:
    if isinstance(value, dict):
        if "Str" in value:
            return {"Str": _normalize_str(value["Str"])}
        if "AnyOf" in value and len(value["AnyOf"]) == 1:
            return _normalize_detection(value["AnyOf"][0])
        return {key: _normalize_detection(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalize_detection(item) for item in value]
    return value


def _normalize_str(value: dict[str, Any]) -> dict[str, Any]:
    value = dict(value)
    op = value.get("op", "Exact")
    parts = list(value.get("pattern", {}).get("parts", []))
    if op == "Contains":
        parts = ["WildcardMulti", *parts, "WildcardMulti"]
    elif op == "StartsWith":
        parts = [*parts, "WildcardMulti"]
    elif op == "EndsWith":
        parts = ["WildcardMulti", *parts]
    value["op"] = "Exact"
    value["pattern"] = {"parts": parts}
    return value
