"""Detection-name glob matching, mirroring rsigma's selector semantics."""

from __future__ import annotations

from collections.abc import Iterable

from sigma.exceptions import SigmaConditionError

from ._condition import Selector


def detection_name_matches(pattern: str, name: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    if pattern.startswith("*"):
        return name.endswith(pattern[1:])
    if "*" in pattern:
        prefix, suffix = pattern.split("*", 1)
        return (
            len(name) >= len(prefix) + len(suffix)
            and name.startswith(prefix)
            and name.endswith(suffix)
        )
    return pattern == name


def name_is_visible(pattern: str, name: str) -> bool:
    return (pattern.startswith("_") or not name.startswith("_")) and detection_name_matches(
        pattern, name
    )


def resolve_selector(selector: Selector, names: Iterable[str]) -> list[str]:
    if selector.pattern is None:
        matched = [name for name in names if not name.startswith("_")]
        pattern = "them"
    else:
        matched = [name for name in names if name_is_visible(selector.pattern, name)]
        pattern = selector.pattern
    if not matched:
        quantifier = "1" if selector.quantifier == "any" else str(selector.quantifier)
        raise SigmaConditionError(
            f"selector '{quantifier} of {pattern}' matches no detection identifier"
        )
    return matched
