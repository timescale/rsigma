"""Array-path parsing, mirroring rsigma's field-path semantics."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sigma.exceptions import SigmaValueError

MAX_ARRAY_SCOPES = 8

_QUANTIFIERS = {
    "any": "any",
    "all": "all",
    "all_or_empty": "allorempty",
    "none": "none",
}


@dataclass(frozen=True)
class PathSegment:
    name: str
    index: int | None = None
    quantifier: str | None = None

    def path_str(self) -> str:
        if self.index is not None:
            return f"{self.name}[{self.index}]"
        return self.name


def escape_brackets(field: str) -> str:
    out: list[str] = []
    for index, char in enumerate(field):
        if char in "[]" and (index == 0 or field[index - 1] != "\\"):
            out.append("\\")
        out.append(char)
    return "".join(out)


def first_unescaped(text: str, target: str) -> int | None:
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == target:
            return index
    return None


def ends_with_unescaped(text: str, target: str) -> bool:
    if not text or text[-1] != target:
        return False
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == target and index == len(text) - 1:
            return True
    return False


def parse_field_path(field_part: str) -> list[PathSegment]:
    segments: list[PathSegment] = []
    for raw in field_part.split("."):
        open_index = first_unescaped(raw, "[")
        if open_index is not None and ends_with_unescaped(raw, "]"):
            name = raw[:open_index]
            token = raw[open_index + 1 : -1]
            if not name:
                raise SigmaValueError(f"array selector without a field name in '{field_part}'")
            if token in _QUANTIFIERS:
                segments.append(PathSegment(name, quantifier=_QUANTIFIERS[token]))
                continue
            try:
                index = int(token)
            except ValueError:
                raise SigmaValueError(
                    f"unknown array selector '[{token}]' in field '{field_part}'; "
                    "only [any], [all], [all_or_empty], [none], and an integer index "
                    "[N] (negative counts from the end) are supported; "
                    "escape a literal bracket as \\[ or \\]"
                ) from None
            segments.append(PathSegment(name, index=index))
        else:
            segments.append(PathSegment(raw))
    return segments


def wrap_array_scopes(segments: list[PathSegment], item: dict[str, Any]) -> dict[str, Any]:
    """Wrap one item in the ``ArrayMatch`` scopes named by its field path.

    The item's ``field`` is replaced with the path after the last quantifier.
    The returned value is the outermost ``ArrayMatch`` body.
    """
    quantified = [i for i, segment in enumerate(segments) if segment.quantifier is not None]
    if not quantified:
        return item
    if len(quantified) > MAX_ARRAY_SCOPES:
        field_part = ".".join(segment.path_str() for segment in segments)
        raise SigmaValueError(
            f"'{field_part}' is nested in more than {MAX_ARRAY_SCOPES} array quantifier "
            "scopes ([any], [all], [all_or_empty], or [none]), counting the blocks around it"
        )
    remaining = segments[quantified[-1] + 1 :]
    inner = dict(item)
    inner["field"] = ".".join(segment.path_str() for segment in remaining) if remaining else None
    body: dict[str, Any] = {"AllOf": [inner]}
    for index in reversed(quantified):
        position = quantified.index(index)
        start = 0 if position == 0 else quantified[position - 1] + 1
        field = ".".join(segment.path_str() for segment in segments[start : index + 1])
        body = {
            "ArrayMatch": {
                "field": field,
                "quantifier": segments[index].quantifier,
                "body": body,
            }
        }
    return body
