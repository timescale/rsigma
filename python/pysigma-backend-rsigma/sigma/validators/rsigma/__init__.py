"""pySigma validators backed by rsigma's lint rules.

Without the rsigma bindings this module exports an empty ``validators`` dict,
so plugin discovery never fails. Each validator lints a rule once and returns
the findings of its own lint rule as pySigma validation issues.
"""

from __future__ import annotations

import logging
import weakref
from pathlib import Path
from typing import Any

import yaml
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule
from sigma.validators.base import (
    SigmaRuleValidator,
    SigmaValidationIssue,
    SigmaValidationIssueSeverity,
)

logger = logging.getLogger(__name__)

try:
    import rsigma
except ImportError:
    logger.debug("rsigma bindings are not installed; no rsigma validators are registered")
    validators: dict[str, type[SigmaRuleValidator]] = {}
else:
    _EXCLUDED = {
        "yaml_parse_error",
        "not_a_mapping",
        "file_read_error",
        "schema_violation",
        "skipped_path",
        "ir_document_error",
    }
    _SEVERITY = {
        "error": SigmaValidationIssueSeverity.HIGH,
        "warning": SigmaValidationIssueSeverity.MEDIUM,
        "info": SigmaValidationIssueSeverity.LOW,
        "hint": SigmaValidationIssueSeverity.LOW,
    }
    _findings: dict[int, list[dict[str, Any]]] = {}

    def _camel(name: str) -> str:
        return "".join(part.capitalize() for part in name.split("_"))

    def _single_document(path: Path) -> bool:
        try:
            with path.open(encoding="utf-8") as handle:
                return sum(1 for _ in yaml.compose_all(handle)) == 1
        except (OSError, yaml.YAMLError):
            return False

    def _lint(rule: SigmaRule | SigmaCorrelationRule) -> list[dict[str, Any]]:
        """Lint ``rule`` once for every validator.

        A file holding several documents is linted per rule, because rsigma's
        findings do not say which document they belong to.
        """
        key = id(rule)
        if key not in _findings:
            source = getattr(rule, "source", None)
            path = getattr(source, "path", None)
            if path is not None and _single_document(Path(path)):
                findings = rsigma.lint_file(str(path))
            else:
                findings = rsigma.lint(yaml.safe_dump(rule.to_dict()))
            _findings[key] = findings
            weakref.finalize(rule, _findings.pop, key, None)
        return _findings[key]

    def _make_validator(
        name: str, description: str, default_severity: str
    ) -> type[SigmaRuleValidator]:
        issue_class = type(
            f"RSigma{_camel(name)}Issue",
            (SigmaValidationIssue,),
            {
                "description": description,
                "severity": _SEVERITY.get(
                    default_severity.lower(), SigmaValidationIssueSeverity.LOW
                ),
            },
        )

        class Validator(SigmaRuleValidator):
            def validate(
                self, rule: SigmaRule | SigmaCorrelationRule
            ) -> list[SigmaValidationIssue]:
                return [issue_class(rules=[rule]) for issue in _lint(rule) if issue["rule"] == name]

        Validator.__name__ = f"RSigma{_camel(name)}Validator"
        return Validator

    validators = {
        f"rsigma_{item['name']}": _make_validator(
            item["name"],
            item.get("description", item["name"]),
            item.get("default_severity", "info"),
        )
        for item in rsigma.lint_rules()
        if item["name"] not in _EXCLUDED
    }
