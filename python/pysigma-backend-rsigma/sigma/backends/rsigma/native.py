"""rsigma's native backends as pySigma targets."""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar, cast

from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaBackendError,
    SigmaConfigurationError,
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
)
from sigma.rule import SigmaRule

from ._document import merge_documents
from .rsigma import RSigmaBackend

_PACKAGE = "pysigma-backend-rsigma"
_RULE_ERROR = re.compile(r"rule '(?P<title>.+?)'(?: failed)?: ")
_UNSUPPORTED = re.compile(r"backend does not support |unsupported ")


class _RuleErrors(Exception):
    """The engine rejected rules of the document; the message has one line per rule."""


class _NativeBackend(RSigmaBackend):
    target = ""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._versions: dict[str, str] = {}

    def convert(
        self,
        rule_collection: SigmaCollection,
        output_format: str | None = None,
        correlation_method: str | None = None,
        callback: Callable[..., Any] | None = None,
    ) -> list[str]:
        document = super().convert(rule_collection, None, correlation_method, callback)
        if not document:
            return []
        if isinstance(document, list):
            document = merge_documents(document, self._identity)
        fmt = output_format or "default"
        options = {
            key: _option_value(key, value)
            for key, value in self.backend_options.items()
            if key not in ("prefer_cli", "rsigma_bin")
        }
        while True:
            try:
                return _queries(self._convert_document(document, fmt, options))
            except _RuleErrors as error:
                remaining = self._skip_failed(document, str(error), fmt, options)
                if remaining is None:
                    raise _conversion_error(rule_collection, str(error)) from error.__cause__
                if not remaining["rules"] and not remaining["correlations"]:
                    return []
                document = remaining

    def _convert_document(self, document: dict[str, Any], fmt: str, options: dict[str, str]) -> Any:
        if not _flag("prefer_cli", self.backend_options.get("prefer_cli", False)):
            try:
                import rsigma
            except ImportError:
                pass
            else:
                try:
                    return rsigma.convert_ir(
                        json.dumps(document), self.target, output_format=fmt, options=options
                    )
                except rsigma.ConvertError as error:
                    raise _RuleErrors(str(error)) from error
        return self._convert_cli(document, fmt, options)

    def _skip_failed(
        self, document: dict[str, Any], message: str, fmt: str, options: dict[str, str]
    ) -> dict[str, Any] | None:
        """Record the rules the engine rejected and return the document without them.

        The engine converts the whole document and reports every failing rule in one
        error, one ``rule '<title>': <error>`` line each. Under ``collect_errors`` each
        failure goes to ``errors`` like a rule pySigma fails to convert, and the rest is
        converted again. Returns ``None`` when the error cannot be attributed to rules.
        """
        if not self.collect_errors:
            return None
        entries: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for section in ("rules", "correlations"):
            for entry in document[section]:
                title = entry.get("metadata", {}).get("title")
                if isinstance(title, str):
                    entries.setdefault(title, []).append((section, entry))
        failures = _rule_failures(message, entries)
        owners = {id(ir): rule for rule, ir in self._converted.values() if ir is not None}
        failed: list[tuple[dict[str, Any], str]] = []
        for title, messages in failures.items():
            candidates = entries[title]
            if len(messages) < len(candidates):
                candidates = [
                    candidate
                    for candidate in candidates
                    if candidate[0] == "correlations"
                    or self._fails_alone(document, candidate[1], fmt, options)
                ]
            for index, (_, entry) in enumerate(candidates):
                failed.append((entry, messages[min(index, len(messages) - 1)]))
        if not failed or any(self._identity(entry) not in owners for entry, _ in failed):
            return None
        for entry, text in failed:
            rule = owners[self._identity(entry)]
            error: SigmaError
            if _UNSUPPORTED.match(text):
                error = SigmaFeatureNotSupportedByBackendError(text, source=rule.source)
            else:
                error = SigmaConversionError(rule, rule.source, text)
            self._failed[id(rule)] = (rule, error)
            self.errors.append((cast(SigmaRule, rule), error))
        skipped = {id(entry) for entry, _ in failed}
        remaining = dict(document)
        for section in ("rules", "correlations"):
            remaining[section] = [entry for entry in document[section] if id(entry) not in skipped]
        return remaining

    def _fails_alone(
        self, document: dict[str, Any], entry: dict[str, Any], fmt: str, options: dict[str, str]
    ) -> bool:
        try:
            self._convert_document({**document, "rules": [entry], "correlations": []}, fmt, options)
        except _RuleErrors:
            return True
        return False

    def _convert_cli(
        self,
        document: dict[str, Any],
        fmt: str,
        options: dict[str, str],
    ) -> dict[str, Any]:
        binary = _binary(cast(str | None, self.backend_options.get("rsigma_bin")))
        version = importlib.metadata.version(_PACKAGE)
        if binary not in self._versions:
            self._versions[binary] = _binary_version(binary)
        found = self._versions[binary]
        if found != version:
            raise SigmaConfigurationError(
                f"rsigma binary {binary} reports version {found}, but "
                f"{_PACKAGE} is {version}; install the matching version with "
                'pip install "pysigma-backend-rsigma[cli]" or set rsigma_bin'
            )
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(document, handle)
            path = handle.name
        try:
            command = [
                binary,
                "backend",
                "convert",
                path,
                "-t",
                self.target,
                "-f",
                fmt,
                "--without-pipeline",
                "--output-format",
                "json",
            ]
            for key, value in options.items():
                command.extend(["-O", f"{key}={value}"])
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            raise SigmaBackendError("rsigma backend convert timed out after 300 seconds") from None
        finally:
            Path(path).unlink(missing_ok=True)
        if result.returncode == 2:
            raise _RuleErrors(result.stderr.strip())
        if result.returncode != 0:
            raise SigmaBackendError(result.stderr.strip())
        return cast(dict[str, Any], json.loads(result.stdout))


def _flag(key: str, value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    raise SigmaConfigurationError(f"backend option '{key}' must be true or false, got {value!r}")


def _option_value(key: str, value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    raise SigmaConfigurationError(
        f"backend option '{key}' takes a single value, got {value!r}; pass it once"
    )


def _conversion_error(rule_collection: SigmaCollection, message: str) -> SigmaError:
    match = _RULE_ERROR.search(message)
    if match is not None:
        rules = [rule for rule in rule_collection.rules if rule.title == match["title"]]
        if len(rules) == 1:
            return SigmaConversionError(rules[0], rules[0].source, message)
    return SigmaBackendError(message)


def _rule_failures(
    message: str, entries: dict[str, list[tuple[str, dict[str, Any]]]]
) -> dict[str, list[str]]:
    """Split an engine error into the errors of each rule title.

    Each failure is a ``rule '<title>': <error>`` line, or ``Error: rule '<title>'
    failed: <error>`` from the binary. Returns an empty dict when a line names no
    rule of the document.
    """
    failures: dict[str, list[str]] = {}
    for line in message.splitlines():
        if not line.strip() or line.startswith("Warning: "):
            continue
        text = line.removeprefix("Error: ")
        matches = [
            title
            for title in entries
            if text.startswith((f"rule '{title}': ", f"rule '{title}' failed: "))
        ]
        if not matches:
            return {}
        title = max(matches, key=len)
        rest = text[len(f"rule '{title}'") :]
        failures.setdefault(title, []).append(rest.removeprefix(" failed").removeprefix(": "))
    return failures


def _queries(result: Any) -> list[str]:
    queries = result.queries if hasattr(result, "queries") else result["queries"]
    return [
        query["query"]
        for query in sorted(
            queries, key=lambda item: item.get("rule_id") or item.get("rule_title") or ""
        )
    ]


def _binary(configured: str | None) -> str:
    candidate = configured or os.environ.get("RSIGMA_BIN") or shutil.which("rsigma")
    if candidate and not Path(candidate).is_file():
        candidate = shutil.which(candidate)
    if not candidate:
        raise SigmaConfigurationError(
            "no rsigma binary found; install the Python bindings with "
            'pip install "pysigma-backend-rsigma[engine]" or the binary with '
            'pip install "pysigma-backend-rsigma[cli]", or set the rsigma_bin backend option'
        )
    return candidate


def _binary_version(binary: str) -> str:
    result = subprocess.run(
        [binary, "--version"], check=False, capture_output=True, text=True, timeout=30
    )
    if result.returncode != 0:
        raise SigmaConfigurationError(
            f"cannot read the version of rsigma binary {binary}: {result.stderr.strip()}"
        )
    first = result.stdout.splitlines()[0] if result.stdout else ""
    parts = first.split()
    return parts[1] if len(parts) > 1 else first.strip()


class RSigmaPostgresBackend(_NativeBackend):
    identifier = "rsigma_postgres"
    target = "postgres"
    formats: ClassVar[dict[str, str]] = {
        "default": "Plain PostgreSQL SQL",
        "view": "CREATE OR REPLACE VIEW for each rule",
        "timescaledb": "TimescaleDB-optimized queries with time_bucket()",
        "continuous_aggregate": "CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)",
        "sliding_window": "Correlation queries using window functions for per-row sliding detection",
    }


class RSigmaLynxDBBackend(_NativeBackend):
    identifier = "rsigma_lynxdb"
    target = "lynxdb"
    formats: ClassVar[dict[str, str]] = {
        "default": "full query: FROM <index> | search ..., or FROM <index> | where ...",
        "minimal": "search expression only (no FROM prefix); * | where ... for a where query",
    }


class RSigmaFibratusBackend(_NativeBackend):
    identifier = "rsigma_fibratus"
    target = "fibratus"
    formats: ClassVar[dict[str, str]] = {
        "default": "one YAML rule document per Sigma rule, --- separated",
        "expr": "filter expression only, no YAML envelope",
        "yaml": "alias of `default`",
        "rule": "alias of `default`",
    }
