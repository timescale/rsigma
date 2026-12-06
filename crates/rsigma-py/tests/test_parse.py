import json

import pytest

import rsigma

RULE = "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"
WARN = "title: T\nstatus: bogus\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"


def test_parse_valid_rule():
    result = rsigma.parse(RULE)
    assert result.collection["rules"][0]["title"] == "T"
    assert result.diagnostics == []


def test_parse_keeps_warnings_when_strict():
    result = rsigma.parse(WARN)
    assert any("bogus" in item["message"] for item in result.diagnostics)


def test_parse_error_raises_with_diagnostics():
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.parse("title: [unterminated")
    assert caught.value.diagnostics


def test_parse_non_strict_keeps_errors():
    result = rsigma.parse("title: [unterminated", strict=False)
    assert result.diagnostics


def test_parse_directory(tmp_path):
    (tmp_path / "a.yml").write_text(RULE)
    result = rsigma.parse_directory(str(tmp_path))
    assert len(result.collection["rules"]) == 1


def test_parse_ir_document():
    document = rsigma.lower(RULE).document
    result = rsigma.parse(document)
    assert result.collection["rules"][0]["title"] == "T"


def test_parse_directory_with_document(tmp_path):
    (tmp_path / "a.yml").write_text(RULE)
    (tmp_path / "b.json").write_text(rsigma.lower(RULE).document)
    result = rsigma.parse_directory(str(tmp_path))
    assert len(result.collection["rules"]) == 2


def test_parse_file_and_directory_accept_paths(tmp_path):
    (tmp_path / "a.yml").write_text(RULE)
    assert rsigma.parse_file(tmp_path / "a.yml").collection["rules"][0]["title"] == "T"
    assert len(rsigma.parse_directory(tmp_path).collection["rules"]) == 1


def test_parse_path_wrong_type_raises_type_error():
    with pytest.raises(TypeError):
        rsigma.parse_file(1)


def test_parse_file_errors_carry_diagnostics(tmp_path):
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.parse_file(tmp_path / "missing.yml")
    assert len(caught.value.diagnostics) == 1
    assert caught.value.diagnostics[0]["severity"] == "error"
    assert "missing.yml" in caught.value.diagnostics[0]["message"]


def test_parse_directory_errors_carry_diagnostics(tmp_path):
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.parse_directory(tmp_path / "missing")
    assert caught.value.diagnostics


def test_parse_ir_document_errors_carry_diagnostics():
    document = json.loads(rsigma.lower(RULE).document)
    document["ir_schema_version"] = 3
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.parse(json.dumps(document))
    assert "IR schema version 3" in caught.value.diagnostics[0]["message"]
