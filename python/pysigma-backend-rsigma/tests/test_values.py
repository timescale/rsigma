RULE = """title: T
logsource:
    product: windows
detection:
    selection:
        {field}
    condition: selection
"""


def matcher(convert, line):
    document = convert(RULE.format(field=line))
    return document["rules"][0]["detections"]["selection"]["AllOf"][0]["matcher"]


def test_endswith(convert):
    assert matcher(convert, "Image|endswith: '\\whoami.exe'") == {
        "Str": {
            "op": "EndsWith",
            "pattern": {"parts": [{"Literal": "\\whoami.exe"}]},
            "case_insensitive": True,
        }
    }


def test_contains_cased(convert):
    value = matcher(convert, "CommandLine|contains|cased: Foo")
    assert value["Str"]["op"] == "Contains"
    assert value["Str"]["case_insensitive"] is False


def test_value_lists_keep_substring_ops(convert):
    for modifier, op in (
        ("contains", "Contains"),
        ("startswith", "StartsWith"),
        ("endswith", "EndsWith"),
    ):
        value = matcher(convert, f"Hashes|{modifier}: [a, b, 'c*d']")
        assert [item["Str"]["op"] for item in value["AnyOf"]] == [op, op, op], value
        assert value["AnyOf"][0]["Str"]["pattern"]["parts"] == [{"Literal": "a"}]
        assert "WildcardMulti" in value["AnyOf"][2]["Str"]["pattern"]["parts"]


def test_mixed_value_lists_use_wildcards(convert):
    value = matcher(convert, "Agent: [exact, '*inside*', 'prefix*']")
    assert [item["Str"]["op"] for item in value["AnyOf"]] == ["Exact"] * 3, value
    assert value["AnyOf"][1]["Str"]["pattern"]["parts"] == [
        "WildcardMulti",
        {"Literal": "inside"},
        "WildcardMulti",
    ]


def test_wildcards(convert):
    value = matcher(convert, "Path: 'C:\\Users*\\x.exe'")
    assert value["Str"]["op"] == "Exact"
    assert value["Str"]["pattern"]["parts"] == [
        {"Literal": "C:\\Users"},
        "WildcardMulti",
        {"Literal": "\\x.exe"},
    ]
    assert matcher(convert, "Path: 'C:\\*\\x.exe'")["Str"]["pattern"]["parts"] == [
        {"Literal": "C:*\\x.exe"}
    ]


def test_single_wildcard_and_escaped_star(convert):
    assert "WildcardSingle" in matcher(convert, "Name: 'a?c'")["Str"]["pattern"]["parts"]
    assert matcher(convert, "Name: 'a\\*c'")["Str"]["pattern"]["parts"] == [{"Literal": "a*c"}]


def test_regex_flags(convert):
    value = matcher(convert, "Value|re|i|m|s: '^a.*b$'")["Regex"]
    assert value["case_insensitive"] is True
    assert value["multiline"] is True
    assert value["dotall"] is True
    assert matcher(convert, "Value|cased: x")["Str"]["case_insensitive"] is False
    multiline = matcher(convert, "Value|re|m: x")["Regex"]
    assert (multiline["multiline"], multiline["dotall"]) == (True, False)
    dotall = matcher(convert, "Value|re|s: x")["Regex"]
    assert (dotall["multiline"], dotall["dotall"]) == (False, True)


def fieldless(convert, line):
    yaml = f"""title: T
logsource:
    product: windows
detection:
    selection:
        {line}
    condition: selection
"""
    item = convert(yaml)["rules"][0]["detections"]["selection"]["AllOf"][0]
    assert item["field"] is None
    return item["matcher"]


def test_fieldless_modifiers_keep_their_meaning(convert):
    assert fieldless(convert, "'|cased': Foo") == {
        "Str": {
            "op": "Exact",
            "pattern": {"parts": [{"Literal": "Foo"}]},
            "case_insensitive": False,
        }
    }
    assert fieldless(convert, "'|startswith': bar") == {
        "Str": {
            "op": "StartsWith",
            "pattern": {"parts": [{"Literal": "bar"}]},
            "case_insensitive": True,
        }
    }
    assert fieldless(convert, "'|expand': '%user%'") == {
        "Expand": {"template": [{"Placeholder": "user"}], "op": "Exact", "case_insensitive": True}
    }
    assert fieldless(convert, "'|re|i': 'x.*y'")["Regex"]["case_insensitive"] is True


def test_cidr_and_numbers(convert):
    assert matcher(convert, "Ip|cidr: 10.0.0.0/8") == {"Cidr": {"network": "10.0.0.0/8"}}
    assert matcher(convert, "Count|gt: 5") == {"NumericGt": {"Literal": {"Integer": 5}}}
    assert matcher(convert, "Count|gte: 5") == {"NumericGte": {"Literal": {"Integer": 5}}}
    assert matcher(convert, "Count|lt: 5") == {"NumericLt": {"Literal": {"Integer": 5}}}
    assert matcher(convert, "Count|lte: 5") == {"NumericLte": {"Literal": {"Integer": 5}}}
    assert matcher(convert, "EventID: 4624") == {"NumericEq": {"Literal": {"Integer": 4624}}}
    assert matcher(convert, "Ratio: 1.5") == {"NumericEq": {"Literal": {"Float": 1.5}}}
    assert matcher(convert, "Count|neq: 5") == {"Not": {"NumericEq": {"Literal": {"Integer": 5}}}}


def test_exists_and_null(convert):
    document = convert(RULE.format(field="Field|exists: true"))
    item = document["rules"][0]["detections"]["selection"]["AllOf"][0]
    assert item["matcher"] == {"Exists": True}
    assert item["exists"] is True
    document = convert(RULE.format(field="Field|exists|neq: true"))
    item = document["rules"][0]["detections"]["selection"]["AllOf"][0]
    assert item["matcher"] == {"Exists": False}
    assert item["exists"] is False
    assert matcher(convert, "Field: null") == "Null"
    assert matcher(convert, "Field: []") == "Null"
    assert matcher(convert, "Field|neq: []") == {"Not": "Null"}


def test_bool_fieldref_and_timestamp(convert):
    assert matcher(convert, "Flag: true") == {"BoolEq": True}
    assert matcher(convert, "User|fieldref: Target") == {
        "FieldRef": {"field": "Target", "op": "Exact", "case_insensitive": True}
    }
    assert matcher(convert, "User|fieldref|startswith: Target")["FieldRef"]["op"] == "StartsWith"
    assert matcher(convert, "User|fieldref|endswith: Target")["FieldRef"]["op"] == "EndsWith"
    assert matcher(convert, "User|fieldref|contains: Target")["FieldRef"]["op"] == "Contains"
    assert matcher(convert, "User|cased|fieldref: Target")["FieldRef"]["case_insensitive"] is False
    assert matcher(convert, "Time|hour: 3") == {
        "TimestampPart": {"part": "Hour", "inner": {"NumericEq": {"Literal": {"Integer": 3}}}}
    }


def test_expand(convert):
    value = matcher(convert, "Path|expand: 'C:\\Users\\%user%\\x'")
    assert value["Expand"]["op"] == "Exact"
    assert value["Expand"]["template"] == [
        {"Literal": "C:\\Users\\"},
        {"Placeholder": "user"},
        {"Literal": "\\x"},
    ]
    assert matcher(convert, "Path|expand|contains: '%user%'")["Expand"]["op"] == "Contains"


def test_encodings_expand(convert):
    for line in ["Cmd|base64offset|contains: x", "Cmd|wide: x", "Cmd|windash|contains: -x"]:
        value = matcher(convert, line)
        assert "Encoded" not in str(value)


def test_value_linking(convert):
    assert "AllOf" in matcher(convert, "Field|all: [a, b]")
    assert "AnyOf" in matcher(convert, "Field: [a, b]")


def test_keyword_list(convert):
    yaml = """title: T
logsource:
    product: windows
detection:
    keywords:
        - 'a'
        - '*b*'
    condition: keywords
"""
    value = convert(yaml)["rules"][0]["detections"]["keywords"]["Keywords"]
    assert "AnyOf" in value
    assert value["AnyOf"][0]["Str"]["op"] == "Contains"


def test_query_expression_placeholder():
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import QueryExpressionPlaceholderTransformation

    pipeline = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %value%"))]
    )
    from sigma.collection import SigmaCollection

    from sigma.backends.rsigma import RSigmaBackend

    yaml = """title: T
logsource:
    product: windows
detection:
    selection:
        Field|expand: '%value%'
    condition: selection
"""
    document = RSigmaBackend(processing_pipeline=pipeline).convert(SigmaCollection.from_yaml(yaml))
    matcher = document["rules"][0]["detections"]["selection"]["AllOf"][0]["matcher"]
    assert matcher["Expand"]["template"] == [{"Placeholder": "value"}]
