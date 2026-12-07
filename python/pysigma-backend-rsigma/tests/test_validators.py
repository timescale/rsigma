import importlib
import sys

from sigma.collection import SigmaCollection
from sigma.validators.base import SigmaValidationIssueSeverity

from sigma.validators.rsigma import validators

RULE = """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""


DESCRIBED = """title: Described
description: has one
author: me
level: high
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""


def test_discovery_only_with_bindings(monkeypatch):
    import sigma.validators.rsigma as module

    assert validators
    monkeypatch.setitem(sys.modules, "rsigma", None)
    importlib.reload(module)
    assert module.validators == {}
    monkeypatch.undo()
    importlib.reload(module)


def test_known_finding_produces_issue():
    collection = SigmaCollection.from_yaml(RULE)
    validator = validators["rsigma_missing_description"]()
    issues = validator.validate(collection.rules[0])
    assert len(issues) == 1
    assert issues[0].rules == [collection.rules[0]]


def test_severity_mapping():
    collection = SigmaCollection.from_yaml(RULE)
    assert (
        validators["rsigma_missing_description"]().validate(collection.rules[0])[0].severity
        == SigmaValidationIssueSeverity.LOW
    )
    assert (
        validators["rsigma_missing_level"]().validate(collection.rules[0])[0].severity
        == SigmaValidationIssueSeverity.MEDIUM
    )


def test_hint_severity_is_low(monkeypatch):
    import rsigma

    import sigma.validators.rsigma as module

    rules = [
        {"name": "some_hint", "default_severity": "Hint", "description": "A hint.", "fix": None}
    ]
    monkeypatch.setattr(rsigma, "lint_rules", lambda: rules)
    importlib.reload(module)
    try:
        issue = module.validators["rsigma_some_hint"]
        assert issue.__name__ == "RSigmaSomeHintValidator"
        monkeypatch.setattr(
            rsigma, "lint", lambda text: [{"rule": "some_hint", "severity": "hint"}]
        )
        [found] = issue().validate(SigmaCollection.from_yaml(RULE).rules[0])
        assert found.severity == SigmaValidationIssueSeverity.LOW
    finally:
        monkeypatch.undo()
        importlib.reload(module)


def test_cache_lints_once_per_rule_across_validators(monkeypatch):
    import sigma.validators.rsigma as module

    calls = []
    original = module.rsigma.lint

    def fake_lint(text):
        calls.append(text)
        return original(text)

    monkeypatch.setattr(module.rsigma, "lint", fake_lint)
    collection = SigmaCollection.from_yaml(RULE)
    for name in ("rsigma_missing_description", "rsigma_missing_level", "rsigma_missing_author"):
        validator = module.validators[name]()
        validator.validate(collection.rules[0])
        validator.validate(collection.rules[0])
    assert len(calls) == 1


def test_multi_rule_file_is_linted_per_rule(tmp_path):
    import sigma.validators.rsigma as module

    path = tmp_path / "rules.yml"
    path.write_text(RULE + "---\n" + DESCRIBED)
    collection = SigmaCollection.load_ruleset([path])
    undescribed, described = collection.rules
    validator = module.validators["rsigma_missing_description"]()
    assert len(validator.validate(undescribed)) == 1
    assert validator.validate(described) == []


def test_single_rule_file_is_linted_from_disk(tmp_path, monkeypatch):
    import sigma.validators.rsigma as module

    path = tmp_path / "rule.yml"
    path.write_text(RULE)
    paths = []
    original = module.rsigma.lint_file

    def fake_lint_file(text):
        paths.append(text)
        return original(text)

    monkeypatch.setattr(module.rsigma, "lint_file", fake_lint_file)
    [rule] = SigmaCollection.load_ruleset([path]).rules
    assert len(module.validators["rsigma_missing_description"]().validate(rule)) == 1
    assert paths == [str(path)]
