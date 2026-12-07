"""IR document assembly and decoding."""

from __future__ import annotations

import json
from collections.abc import Callable
from importlib.metadata import PackageNotFoundError, version
from typing import Any

IR_DOCUMENT_FORMAT = "rsigma-ir"
IR_SCHEMA_VERSION = 4


def producer() -> str:
    def safe(name: str) -> str:
        try:
            return version(name)
        except PackageNotFoundError:
            return "unknown"

    return f"pysigma-backend-rsigma {safe('pysigma-backend-rsigma')} (pySigma {safe('pysigma')})"


def single_document(
    rules: list[dict[str, Any]], correlations: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "format": IR_DOCUMENT_FORMAT,
        "ir_schema_version": IR_SCHEMA_VERSION,
        "producer": producer(),
        "rules": rules,
        "correlations": correlations,
    }


def canonical_text(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def merge_documents(
    documents: list[dict[str, Any]], identity: Callable[[dict[str, Any]], int] = id
) -> dict[str, Any]:
    """Merge per-rule documents, keeping each rule and correlation object once.

    Entries are deduplicated by ``identity`` (object identity by default), so two
    distinct rules with identical content both stay.
    """
    rules: list[dict[str, Any]] = []
    correlations: list[dict[str, Any]] = []
    seen_rules: set[int] = set()
    seen_correlations: set[int] = set()
    for document in documents:
        for rule in document["rules"]:
            if identity(rule) not in seen_rules:
                seen_rules.add(identity(rule))
                rules.append(rule)
        for correlation in document["correlations"]:
            if identity(correlation) not in seen_correlations:
                seen_correlations.add(identity(correlation))
                correlations.append(correlation)
    first = documents[0]
    merged = single_document(rules, correlations)
    merged["producer"] = first.get("producer")
    if "$schema" in first:
        merged["$schema"] = first["$schema"]
    return merged


def decode_ir_text(text: str) -> dict[str, Any]:
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError("not an rsigma IR document: expected a JSON object")  # noqa: TRY004
    if value.get("format") != IR_DOCUMENT_FORMAT:
        raise ValueError(f"not an rsigma IR document: expected format {IR_DOCUMENT_FORMAT!r}")
    if value.get("ir_schema_version") != IR_SCHEMA_VERSION:
        raise ValueError(
            f"IR schema version {value.get('ir_schema_version')} is not supported; "
            f"this backend writes version {IR_SCHEMA_VERSION}"
        )
    return value
