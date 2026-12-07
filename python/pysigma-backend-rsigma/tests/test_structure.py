import pytest
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND
from sigma.exceptions import SigmaConditionError
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    DropDetectionItemTransformation,
)
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem
from sigma.types import SigmaString

from sigma.backends.rsigma import RSigmaBackend
from sigma.backends.rsigma._document import canonical_text


def _drop(fields):
    return ProcessingPipeline(
        [
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(fields)],
            )
        ]
    )


def test_map(convert):
    document = convert(
        """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""
    )
    assert document["rules"][0]["detections"] == {
        "selection": {
            "AllOf": [
                {
                    "field": "a",
                    "matcher": {
                        "Str": {
                            "op": "Exact",
                            "pattern": {"parts": [{"Literal": "b"}]},
                            "case_insensitive": True,
                        }
                    },
                    "exists": None,
                }
            ]
        }
    }


def test_list_of_maps(convert):
    document = convert(
        """title: T
logsource: {product: windows}
detection:
    selection:
        - {a: b}
        - {c: d}
    condition: selection
"""
    )
    assert "AnyOf" in document["rules"][0]["detections"]["selection"]
    assert len(document["rules"][0]["detections"]["selection"]["AnyOf"]) == 2


def test_mixed_and(convert):
    collection = SigmaCollection.from_yaml(
        """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""
    )
    rule = collection.rules[0]
    item = SigmaDetectionItem("a", [], [SigmaString("b")])
    nested = SigmaDetection([SigmaDetectionItem("c", [], [SigmaString("d")])])
    rule.detection.detections["selection"] = SigmaDetection(
        [item, nested], item_linking=ConditionAND
    )
    document = RSigmaBackend().convert(collection)
    assert document["rules"][0]["detections"]["selection"] == {
        "And": [
            {
                "AllOf": [
                    {
                        "field": "a",
                        "matcher": {
                            "Str": {
                                "op": "Exact",
                                "pattern": {"parts": [{"Literal": "b"}]},
                                "case_insensitive": True,
                            }
                        },
                        "exists": None,
                    }
                ]
            },
            {
                "AllOf": [
                    {
                        "field": "c",
                        "matcher": {
                            "Str": {
                                "op": "Exact",
                                "pattern": {"parts": [{"Literal": "d"}]},
                                "case_insensitive": True,
                            }
                        },
                        "exists": None,
                    }
                ]
            },
        ]
    }


def test_keyword_detection(convert):
    document = convert(
        """title: T
logsource: {product: windows}
detection:
    keywords: [a, '*b*']
    condition: keywords
"""
    )
    assert (
        document["rules"][0]["detections"]["keywords"]["Keywords"]["AnyOf"][0]["Str"]["op"]
        == "Contains"
    )


def test_selectors(convert):
    yaml = """title: T
logsource: {product: windows}
detection:
    selection_a: {a: b}
    selection_b: {c: d}
    condition: __CONDITION__
"""
    document = convert(yaml.replace("__CONDITION__", "1 of selection_*"))
    assert document["rules"][0]["conditions"] == [
        {"Selector": {"quantifier": "Any", "pattern": {"Pattern": "selection_*"}}}
    ]
    document = convert(yaml.replace("__CONDITION__", "all of them"))
    assert document["rules"][0]["conditions"] == [
        {"Selector": {"quantifier": "All", "pattern": "Them"}}
    ]
    document = convert(yaml.replace("__CONDITION__", "2 of selection_*"))
    assert document["rules"][0]["conditions"] == [
        {"Selector": {"quantifier": {"Count": 2}, "pattern": {"Pattern": "selection_*"}}}
    ]


def test_sorted_detection_names(convert):
    document = convert(
        """title: T
logsource: {product: windows}
detection:
    z: {a: b}
    a: {c: d}
    condition: z or a
"""
    )
    assert list(document["rules"][0]["detections"]) == ["a", "z"]


def test_deterministic_generated_names():
    yaml = """title: Base
name: base
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Filter
logsource: {product: windows}
filter:
    rules: [base]
    selection: {c: d}
    condition: selection
"""
    outputs = []
    for _ in range(2):
        backend = RSigmaBackend(
            processing_pipeline=ProcessingPipeline(
                [ProcessingItem(AddConditionTransformation({"x": "y"}))]
            )
        )
        document = backend.convert(SigmaCollection.from_yaml(yaml))
        outputs.append(canonical_text(document))
    assert outputs[0] == outputs[1]
    assert "_filt_1_" in outputs[0]
    assert "_cond_1" in outputs[0]


def test_name_collision_skipping(convert):
    document = convert(
        """title: Base
name: base
logsource: {product: windows}
detection:
    _filt_1_: {x: y}
    selection: {a: b}
    condition: selection and _filt_1_
---
title: Filter
logsource: {product: windows}
filter:
    rules: [base]
    selection: {c: d}
    condition: selection
"""
    )
    assert sorted(document["rules"][0]["detections"]) == [
        "_filt_1_",
        "_filt_2_selection",
        "selection",
    ]


def test_filter_selector_is_renamed_by_prefix(convert):
    document = convert(
        """title: Base
name: base
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Filter
logsource: {product: windows}
filter:
    rules: [base]
    filter_one: {c: d}
    filter_two: {e: f}
    selection: {g: h}
    condition: not 1 of filter_* and not selection
"""
    )
    rule = document["rules"][0]
    assert sorted(rule["detections"]) == [
        "_filt_1_filter_one",
        "_filt_1_filter_two",
        "_filt_1_selection",
        "selection",
    ]
    assert rule["conditions"] == [
        {
            "And": [
                {"Detection": "selection"},
                {
                    "Not": {
                        "Selector": {
                            "quantifier": "Any",
                            "pattern": {"Pattern": "_filt_1_filter_*"},
                        }
                    }
                },
                {"Not": {"Detection": "_filt_1_selection"}},
            ]
        }
    ]


def test_two_filters_get_distinct_prefixes(convert):
    filter_rule = """title: Filter {n}
logsource: {{product: windows}}
filter:
    rules: [base]
    filter_{n}: {{c{n}: d}}
    condition: not 1 of filter_*
"""
    document = convert(
        """title: Base
name: base
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
"""
        + filter_rule.format(n=1)
        + "---\n"
        + filter_rule.format(n=2)
    )
    assert sorted(document["rules"][0]["detections"]) == [
        "_filt_1_filter_1",
        "_filt_2_filter_2",
        "selection",
    ]


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        (
            "selection and not filter_typo",
            "condition references unknown detection identifier 'filter_typo'",
        ),
        ("selectoin", "condition references unknown detection identifier 'selectoin'"),
        ("sel*", "condition 'sel*': unexpected '*' at column 4"),
        (
            "selection and not 1 of filter_*",
            "selector '1 of filter_*' matches no detection identifier",
        ),
        ("all of them", None),
        ("all of _hidden*", "selector 'all of _hidden*' matches no detection identifier"),
        ("2 of other_*", "selector '2 of other_*' matches no detection identifier"),
    ],
)
def test_unresolved_condition_references_raise(convert, condition, message):
    yaml = f"""title: T
logsource: {{product: windows}}
detection:
    selection: {{a: b}}
    condition: {condition}
"""
    if message is None:
        assert convert(yaml)["rules"][0]["conditions"]
        return
    with pytest.raises(SigmaConditionError) as error:
        convert(yaml)
    assert str(error.value) == message


def test_unresolved_reference_is_reported_before_pruning():
    backend = RSigmaBackend(processing_pipeline=_drop(["a"]))
    with pytest.raises(SigmaConditionError, match="unknown detection identifier 'missing'"):
        backend.convert(
            SigmaCollection.from_yaml(
                """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    other: {c: d}
    condition: other and not missing
"""
            )
        )


def test_not_over_pruned_operand_is_pruned():
    backend = RSigmaBackend(processing_pipeline=_drop(["c"]))
    document = backend.convert(
        SigmaCollection.from_yaml(
            """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    other: {c: d}
    condition: selection and not other
"""
        )
    )
    assert document["rules"][0]["conditions"] == [{"Detection": "selection"}]


def test_emptied_detection_is_pruned():
    backend = RSigmaBackend(processing_pipeline=_drop(["a"]))
    document = backend.convert(
        SigmaCollection.from_yaml(
            """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""
        )
    )
    assert document == []


def test_pruned_and_operand_is_dropped():
    backend = RSigmaBackend(processing_pipeline=_drop(["c"]))
    document = backend.convert(
        SigmaCollection.from_yaml(
            """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    other: {c: d}
    condition: selection and other
"""
        )
    )
    assert list(document["rules"][0]["detections"]) == ["selection"]
    assert document["rules"][0]["conditions"] == [{"Detection": "selection"}]


def test_partly_pruned_selector_keeps_pattern():
    backend = RSigmaBackend(processing_pipeline=_drop(["c"]))
    document = backend.convert(
        SigmaCollection.from_yaml(
            """title: T
logsource: {product: windows}
detection:
    filter_1: {a: b}
    filter_2: {c: d}
    condition: 1 of filter_*
"""
        )
    )
    assert list(document["rules"][0]["detections"]) == ["filter_1"]
    assert document["rules"][0]["conditions"] == [
        {"Selector": {"quantifier": "Any", "pattern": {"Pattern": "filter_*"}}}
    ]


def test_fully_pruned_selector_omits_rule():
    backend = RSigmaBackend(processing_pipeline=_drop(["a", "c"]))
    document = backend.convert(
        SigmaCollection.from_yaml(
            """title: T
logsource: {product: windows}
detection:
    filter_1: {a: b}
    filter_2: {c: d}
    condition: 1 of filter_*
"""
        )
    )
    assert document == []
