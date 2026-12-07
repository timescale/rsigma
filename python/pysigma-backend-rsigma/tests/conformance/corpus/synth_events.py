"""Synthesize one positive event per rule from its first detection value."""

from __future__ import annotations

from typing import Any

from sigma.rule import SigmaRule
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaString,
    SigmaTimestampPart,
)


def _plain(value: Any) -> Any:
    if isinstance(value, SigmaString):
        return "".join(part for part in value.iter_parts() if isinstance(part, str))
    if isinstance(value, SigmaExpansion):
        return _plain(value.values[0]) if value.values else None
    if isinstance(value, SigmaNumber):
        return value.number
    if isinstance(value, SigmaTimestampPart):
        return value.number
    if isinstance(value, SigmaBool):
        return value.boolean
    if isinstance(value, SigmaNull):
        return None
    if isinstance(value, SigmaCIDRExpression):
        return value.cidr.split("/", 1)[0]
    if isinstance(value, SigmaCompareExpression):
        return value.number.number
    if isinstance(value, SigmaExists):
        return "present"
    return None


def _collect(detection: SigmaDetection, event: dict[str, Any]) -> None:
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            _collect(item, event)
        elif isinstance(item, SigmaDetectionItem) and item.field is not None and item.value:
            value = _plain(item.value[0])
            if value is not None:
                event[item.field] = value


def synthesize(rule: SigmaRule) -> dict[str, Any] | None:
    event: dict[str, Any] = {}
    for detection in rule.detection.detections.values():
        _collect(detection, event)
    return event or None
