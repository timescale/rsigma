"""Sigma specification version handling for array paths."""

from __future__ import annotations

import math
import warnings
from typing import Any

SPEC_VERSION_FLOOR = 2
SPEC_VERSION_ARRAY_MATCHING = 3
SPEC_VERSION_SUPPORTED = 3


def major_from_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        return int(value)
    if isinstance(value, str):
        text = value.strip().lstrip("vV")
        head = text.split(".", 1)[0]
        try:
            return int(head)
        except ValueError:
            return None
    return None


def resolve_major(value: Any) -> int | None:
    major = major_from_value(value)
    if major is None:
        warnings.warn(
            f"invalid sigma-version: {value!r} (expected a major version integer like 3, "
            'or a release string like "2.1.0")',
            stacklevel=2,
        )
        return None
    if major < SPEC_VERSION_FLOOR:
        return SPEC_VERSION_FLOOR
    if major > SPEC_VERSION_SUPPORTED:
        raise ValueError(
            f"sigma-version {major} is newer than the supported specification major "
            f"{SPEC_VERSION_SUPPORTED}; upgrade the tool or target a supported version"
        )
    return major


def array_matching_enabled(major: int | None) -> bool:
    return major is not None and major >= SPEC_VERSION_ARRAY_MATCHING
