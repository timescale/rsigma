import pytest

import rsigma

UNFORMATTED = "title: T\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n"
DUPLICATE = "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\ntags: [attack.t1110, attack.t1110]\n"


def test_fmt_is_idempotent():
    once = rsigma.fmt(UNFORMATTED)
    assert once != UNFORMATTED
    assert "\n    selection:\n        EventID: 1\n" in once
    assert rsigma.fmt(once) == once


def test_fmt_yaml_error_carries_diagnostics():
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.fmt("title: [unterminated")
    assert caught.value.diagnostics[0]["kind"] == "yaml_syntax"


def test_fmt_ir_document_canonical():
    document = rsigma.lower(UNFORMATTED).document
    canonical = rsigma.fmt(document)
    assert canonical == rsigma.fmt(canonical)
    assert canonical.startswith("{\n")


def test_fix_yaml_applies_safe_fix():
    result = rsigma.fix(DUPLICATE)
    assert result.applied >= 1
    assert result.text.count("attack.t1110") == 1


def test_fix_ir_document_applies_safe_fix():
    document = rsigma.lower(DUPLICATE).document
    result = rsigma.fix(document)
    assert result.applied >= 1
    parsed = rsigma.parse(result.text)
    assert parsed.collection["rules"][0]["tags"] == ["attack.t1110"]
