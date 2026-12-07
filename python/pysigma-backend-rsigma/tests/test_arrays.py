import pytest
from sigma.exceptions import SigmaTypeError, SigmaValueError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from sigma.backends.rsigma._arrays import (
    PathSegment,
    escape_brackets,
    parse_field_path,
    wrap_array_scopes,
)


def test_v2_escapes_brackets():
    assert escape_brackets("connections[any].ip") == "connections\\[any\\].ip"
    assert escape_brackets("a\\[0\\]") == "a\\[0\\]"
    assert escape_brackets("a\\[0]") == "a\\[0\\]"
    assert escape_brackets("[x]") == "\\[x\\]"


def test_v3_any_path_wraps_array_match():
    segments = parse_field_path("connections[any].ip")
    assert segments == [
        PathSegment("connections", quantifier="any"),
        PathSegment("ip"),
    ]
    body = wrap_array_scopes(
        segments, {"field": "connections[any].ip", "matcher": "Null", "exists": None}
    )
    assert body == {
        "ArrayMatch": {
            "field": "connections",
            "quantifier": "any",
            "body": {"AllOf": [{"field": "ip", "matcher": "Null", "exists": None}]},
        }
    }


def test_v3_quantifier_on_last_segment_has_no_field():
    segments = parse_field_path("connections[any]")
    body = wrap_array_scopes(
        segments, {"field": "connections[any]", "matcher": "Null", "exists": None}
    )
    assert body["ArrayMatch"]["body"] == {
        "AllOf": [{"field": None, "matcher": "Null", "exists": None}]
    }


def test_v3_positional_index_stays_literal():
    assert parse_field_path("args[0]") == [PathSegment("args", index=0)]
    segments = parse_field_path("args[-1].name")
    assert segments == [PathSegment("args", index=-1), PathSegment("name")]
    assert wrap_array_scopes(segments, {"field": "args[-1].name"}) == {"field": "args[-1].name"}


def test_v3_nested_quantifiers():
    segments = parse_field_path("a[any].b[all].c")
    body = wrap_array_scopes(
        segments, {"field": "a[any].b[all].c", "matcher": "Null", "exists": None}
    )
    assert body == {
        "ArrayMatch": {
            "field": "a",
            "quantifier": "any",
            "body": {
                "ArrayMatch": {
                    "field": "b",
                    "quantifier": "all",
                    "body": {"AllOf": [{"field": "c", "matcher": "Null", "exists": None}]},
                }
            },
        }
    }


def test_v3_unknown_selector_raises():
    with pytest.raises(SigmaValueError, match="unknown array selector '\\[foo\\]'"):
        parse_field_path("a[foo]")
    with pytest.raises(SigmaValueError, match="array selector without a field name"):
        parse_field_path("[any].b")


def test_v3_too_many_scopes_raises():
    field = ".".join(f"a{i}[any]" for i in range(9))
    with pytest.raises(SigmaValueError, match="nested in more than 8 array quantifier"):
        wrap_array_scopes(parse_field_path(field), {"field": field})


def test_array_path_error_is_collected():
    from sigma.collection import SigmaCollection

    from sigma.backends.rsigma import RSigmaBackend

    yaml = """title: Broken
sigma-version: 3
logsource:
    product: windows
detection:
    selection:
        a[foo]: b
    condition: selection
"""
    backend = RSigmaBackend(collect_errors=True)
    assert backend.convert(SigmaCollection.from_yaml(yaml)) == []
    [(rule, error)] = backend.errors
    assert rule.title == "Broken"
    assert isinstance(error, SigmaValueError)


def test_conversion_does_not_mutate_the_rule():
    from sigma.collection import SigmaCollection

    from sigma.backends.rsigma import RSigmaBackend

    yaml = """title: T
sigma-version: 3
logsource:
    product: windows
detection:
    selection:
        conn[any].ip: 10.0.0.1
    condition: selection
"""
    collection = SigmaCollection.from_yaml(yaml)
    first = RSigmaBackend().convert(collection)
    second = RSigmaBackend().convert(collection)
    assert first == second
    assert first["rules"][0]["sigma_version"] == 3
    assert "ArrayMatch" in first["rules"][0]["detections"]["selection"]
    assert collection.rules[0].custom_attributes == {"sigma-version": 3}


def test_mixed_items_and_blocks_use_and(convert):
    yaml = """title: T
sigma-version: 3
logsource:
    product: windows
detection:
    selection:
        plain: value
        connections[any].ip|cidr: '10.0.0.0/8'
    condition: selection
"""
    document = convert(yaml)
    assert document["rules"][0]["detections"]["selection"] == {
        "And": [
            {
                "AllOf": [
                    {
                        "field": "plain",
                        "matcher": {
                            "Str": {
                                "op": "Exact",
                                "pattern": {"parts": [{"Literal": "value"}]},
                                "case_insensitive": True,
                            }
                        },
                        "exists": None,
                    }
                ]
            },
            {
                "ArrayMatch": {
                    "field": "connections",
                    "quantifier": "any",
                    "body": {
                        "AllOf": [
                            {
                                "field": "ip",
                                "matcher": {"Cidr": {"network": "10.0.0.0/8"}},
                                "exists": None,
                            }
                        ]
                    },
                }
            },
        ]
    }


def test_field_mapping_applies_before_decoding(convert):
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                FieldMappingTransformation({"connections[any].ip": "connections[any].target"})
            )
        ]
    )
    yaml = """title: T
sigma-version: 3
logsource:
    product: windows
detection:
    selection:
        connections[any].ip|cidr: '10.0.0.0/8'
    condition: selection
"""
    document = convert(yaml, pipeline=pipeline)
    body = document["rules"][0]["detections"]["selection"]["ArrayMatch"]["body"]["AllOf"][0]
    assert body["field"] == "target"


def test_sigma_version_popped_from_custom_attributes(convert):
    yaml = """title: T
sigma-version: 3
custom:
    keep: value
logsource:
    product: windows
detection:
    selection:
        a[any].b: c
    condition: selection
"""
    document = convert(yaml)
    rule = document["rules"][0]
    assert rule["sigma_version"] == 3
    assert rule["metadata"]["custom_attributes"] == {"custom": {"keep": "value"}}


def test_unsupported_sigma_version_raises(convert):
    yaml = """title: T
sigma-version: 4
logsource:
    product: windows
detection:
    selection:
        a: b
    condition: selection
"""
    with pytest.raises(SigmaValueError, match="sigma-version 4 is newer than the supported"):
        convert(yaml)


def test_mapping_block_rejected_by_pysigma():
    from sigma.collection import SigmaCollection

    yaml = """title: T
sigma-version: 3
logsource:
    product: windows
detection:
    selection:
        connections[any]:
            ip|cidr: '10.0.0.0/8'
    condition: selection
"""
    with pytest.raises(SigmaTypeError):
        SigmaCollection.from_yaml(yaml)
