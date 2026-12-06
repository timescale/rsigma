import json
from pathlib import Path

import pytest

import rsigma

RULE = "title: Whoami\nid: 11111111-1111-4111-8111-111111111111\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection\n"
GOLDEN = Path(__file__).resolve().parent / "golden" / "convert"


def test_postgres_and_lynxdb_goldens():
    for target in ["postgres", "lynxdb"]:
        expected = json.loads((GOLDEN / f"{target}.json").read_text())["queries"]
        result = rsigma.convert(RULE, target)
        assert result.queries == expected


def test_convert_ir_matches_convert():
    document = rsigma.lower(RULE).document
    assert rsigma.convert_ir(document, "postgres").queries == rsigma.convert(RULE, "postgres").queries


def test_unknown_target():
    with pytest.raises(rsigma.ConvertError) as caught:
        rsigma.convert(RULE, "splunk")
    assert "available" in str(caught.value)


def test_options_passthrough():
    result = rsigma.convert(RULE, "postgres", options={"table": "proc"})
    assert "FROM proc" in result.queries[0]["query"]


def test_pipeline_state_attribute_sets_table():
    yaml = "title: State\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\ncustom_attributes:\n    rsigma.pipeline_state:\n        table: proc\n"
    document = rsigma.lower(yaml).document
    result = rsigma.convert_ir(document, "postgres")
    assert "FROM proc" in result.queries[0]["query"]


def test_rule_conversion_failure_raises():
    fieldref = "title: Fieldref\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|fieldref: Other\n    condition: selection\n"
    with pytest.raises(rsigma.ConvertError) as caught:
        rsigma.convert(fieldref + "---\n" + RULE, "lynxdb")
    lines = str(caught.value).splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("rule 'Fieldref': ")
    with pytest.raises(rsigma.ConvertError):
        rsigma.convert_ir(rsigma.lower(fieldref).document, "lynxdb")


def test_convert_yaml_syntax_error_raises_parse_error():
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.convert("title: [unterminated", "postgres")
    assert caught.value.diagnostics[0]["kind"] == "yaml_syntax"
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.convert_ir("{}", "postgres")
    assert caught.value.diagnostics


def test_convert_ir_accepts_bytes():
    document = rsigma.lower(RULE).document
    assert rsigma.convert_ir(document.encode(), "postgres").queries == rsigma.convert_ir(document, "postgres").queries
    with pytest.raises(TypeError):
        rsigma.convert_ir(1, "postgres")


def test_options_types():
    for options in ({"table": 1}, {1: "proc"}, [("table", "proc")]):
        with pytest.raises(TypeError):
            rsigma.convert(RULE, "postgres", options=options)
    with pytest.raises(TypeError):
        rsigma.convert(RULE, "postgres", pipelines="sysmon")
