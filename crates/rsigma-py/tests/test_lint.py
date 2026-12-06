import pytest

import rsigma

NO_DESCRIPTION = "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"


def test_lint_known_warning():
    findings = rsigma.lint(NO_DESCRIPTION)
    assert any(item["rule"] == "missing_description" for item in findings)


def test_lint_config_disables_rule(tmp_path):
    config = tmp_path / ".rsigma-lint.yml"
    config.write_text("disabled_rules:\n  - missing_description\n")
    findings = rsigma.lint(NO_DESCRIPTION, config=str(config))
    assert not any(item["rule"] == "missing_description" for item in findings)


def test_lint_rules_catalogue_shape():
    catalogue = rsigma.lint_rules()
    assert catalogue
    names = {item["name"] for item in catalogue}
    assert len(names) == len(catalogue)
    for item in catalogue:
        assert {"name", "default_severity", "fix", "description"} <= set(item)


def test_lint_ir_document_paths():
    document = rsigma.lower(NO_DESCRIPTION).document
    findings = rsigma.lint(document)
    assert any(item["path"].startswith("/rules/0") for item in findings)


def test_lint_file_accepts_paths(tmp_path):
    rule = tmp_path / "rule.yml"
    rule.write_text(NO_DESCRIPTION)
    config = tmp_path / ".rsigma-lint.yml"
    config.write_text("disabled_rules:\n  - missing_description\n")
    assert any(item["rule"] == "missing_description" for item in rsigma.lint_file(rule))
    assert not any(item["rule"] == "missing_description" for item in rsigma.lint_file(rule, config=config))
    assert any(item["rule"] == "missing_description" for item in rsigma.lint_directory(tmp_path))


def test_lint_missing_config_raises_os_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        rsigma.lint(NO_DESCRIPTION, config=tmp_path / "missing.yml")


def test_lint_invalid_config_raises_value_error(tmp_path):
    config = tmp_path / ".rsigma-lint.yml"
    config.write_text("severity_overrides:\n  missing_description: loud\n")
    with pytest.raises(ValueError, match="invalid lint config"):
        rsigma.lint(NO_DESCRIPTION, config=config)


def test_lint_file_errors_carry_diagnostics(tmp_path):
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.lint_file(tmp_path / "missing.yml")
    assert "missing.yml" in caught.value.diagnostics[0]["message"]
