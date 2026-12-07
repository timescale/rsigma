import json
import subprocess
import tempfile
from pathlib import Path

import pytest

import rsigma

RULE = "title: T\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection\n"


@pytest.mark.cli
def test_lower_matches_cli(rsigma_bin):
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as handle:
        handle.write(RULE)
        path = handle.name
    try:
        cli = subprocess.run(
            [str(rsigma_bin), "rule", "lower", path, "--output-format", "ndjson", "--quiet"],
            text=True,
            capture_output=True,
            check=True,
        )
    finally:
        Path(path).unlink(missing_ok=True)
    expected = json.loads(cli.stdout)
    expected["producer"] = "rsigma VERSION"
    actual = rsigma.lower(RULE).document
    value = json.loads(actual)
    value["producer"] = "rsigma VERSION"
    assert value == expected


def test_lower_with_builtin_pipeline():
    result = rsigma.lower(RULE, pipelines=["sysmon"])
    assert "EventID" in result.document


def test_lower_strict_raises():
    bad = "title: Bad\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|expand: 'a*b%x%'\n    condition: selection\n"
    with pytest.raises(rsigma.ConvertError) as caught:
        rsigma.lower(bad + "---\n" + bad.replace("title: Bad", "title: Worse"))
    lines = str(caught.value).splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("error: rule 'Bad': ")
    assert lines[1].startswith("error: rule 'Worse': ")


def test_lower_skip_unsupported_lists_skipped():
    bad = "title: Bad\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|expand: 'a*b%x%'\n    condition: selection\n"
    result = rsigma.lower(bad, skip_unsupported=True)
    assert result.skipped
    assert result.skipped[0]["kind"] == "rule"


def test_lower_yaml_syntax_error_raises_parse_error():
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.lower("title: [unterminated")
    assert caught.value.diagnostics[0]["kind"] == "yaml_syntax"
