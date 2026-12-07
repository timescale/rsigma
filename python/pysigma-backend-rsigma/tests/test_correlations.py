import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConversionError, SigmaValueError
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import ReplaceQueryTransformation
from sigma.processing.transformations import (
    DropDetectionItemTransformation,
    SetCustomAttributeTransformation,
    Transformation,
)

from sigma.backends.rsigma import RSigmaBackend

BASE = """title: Base
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""


def _correlation(
    extra="",
    condition="gte: 10",
    type_="event_count",
    rules="[11111111-1111-4111-8111-111111111111]",
):
    return f"""title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: {type_}
    rules: {rules}
    group-by: [User]
    timespan: 5m
{extra}    condition:
        {condition}
"""


def _convert(yaml, pipeline=None):
    backend = RSigmaBackend(processing_pipeline=pipeline)
    return backend.convert(SigmaCollection.from_yaml(yaml))


def test_event_count(convert):
    document = convert(BASE + "---\n" + _correlation())
    correlation = document["correlations"][0]
    assert correlation["correlation_type"] == "event_count"
    assert correlation["condition"] == {
        "Threshold": {"predicates": [["Gte", 10]], "field": None, "percentile": None}
    }
    assert correlation["rules"] == ["11111111-1111-4111-8111-111111111111"]
    assert correlation["group_by"] == ["User"]
    assert correlation["timespan"] == {
        "count": 5,
        "unit": "Minute",
        "seconds": 300,
        "original": "5m",
    }


def test_all_eight_types(convert):
    cases = {
        "event_count": ("gte: 10", None),
        "value_count": ("field: User\ngte: 10", ["User"]),
        "value_sum": ("field: Amount\ngte: 10", ["Amount"]),
        "value_avg": ("field: Amount\ngte: 10", ["Amount"]),
        "value_percentile": ("field: Amount\ngte: 10\npercentile: 95", ["Amount"]),
        "value_median": ("field: Amount\ngte: 10", ["Amount"]),
        "temporal": ("gte: 10", None),
        "temporal_ordered": ("gte: 10", None),
    }
    for type_, (condition, field) in cases.items():
        condition = condition.replace("\n", "\n        ")
        document = convert(BASE + "---\n" + _correlation(condition=condition, type_=type_))
        correlation = document["correlations"][0]
        assert correlation["correlation_type"] == type_
        assert correlation["condition"]["Threshold"]["field"] == field
    assert True


def test_extended_temporal(convert):
    yaml = """title: A
name: a
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {x: y}
    condition: selection
---
title: B
name: b
id: 33333333-3333-4333-8333-333333333333
logsource: {product: windows}
detection:
    selection: {x: y}
    condition: selection
---
title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: temporal
    group-by: [User]
    timespan: 5m
    condition: a and b
"""
    document = convert(yaml)
    correlation = document["correlations"][0]
    assert correlation["correlation_type"] == "temporal"
    assert correlation["rules"] == ["a", "b"]
    assert correlation["condition"] == {
        "Extended": {"And": [{"Identifier": "a"}, {"Identifier": "b"}]}
    }


def test_aliases(convert):
    yaml = """title: A
name: a
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {x: y}
    condition: selection
---
title: B
name: b
id: 33333333-3333-4333-8333-333333333333
logsource: {product: windows}
detection:
    selection: {x: y}
    condition: selection
---
title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: temporal
    rules: [a, b]
    group-by: [User]
    timespan: 5m
    condition: a and b
    aliases:
        user:
            a: User
            b: TargetUser
"""
    document = convert(yaml)
    assert document["correlations"][0]["aliases"] == [
        {"alias": "user", "mapping": {"a": "User", "b": "TargetUser"}}
    ]


def test_generate_true_and_false(convert):
    document = convert(BASE + "---\n" + _correlation(extra="    generate: true\n"))
    assert document["correlations"][0]["generate"] is True
    document = convert(BASE + "---\n" + _correlation(extra="    generate: false\n"))
    assert document["correlations"][0]["generate"] is False
    assert [rule["metadata"]["title"] for rule in document["rules"]] == ["Base"]


def test_chained_correlations(convert):
    yaml = """title: Base
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Corr1
name: corr1
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: event_count
    rules: [11111111-1111-4111-8111-111111111111]
    group-by: [User]
    timespan: 5m
    condition: {gte: 2}
---
title: Corr2
name: corr2
id: 33333333-3333-4333-8333-333333333333
correlation:
    type: event_count
    rules: [corr1]
    group-by: [User]
    timespan: 10m
    condition: {gte: 1}
"""
    document = convert(yaml)
    assert len(document["correlations"]) == 2
    assert document["correlations"][1]["rules"] == ["corr1"]


def test_uuid_references_normalized(convert):
    yaml = BASE.replace(
        "11111111-1111-4111-8111-111111111111", "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"
    )
    document = convert(
        yaml + "---\n" + _correlation(rules="[ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF]")
    )
    assert document["correlations"][0]["rules"] == ["abcdefab-cdef-4abc-8def-abcdefabcdef"]


def test_session_window_from_attributes(convert):
    document = convert(BASE + "---\n" + _correlation(extra="    window: session\n    gap: 1m\n"))
    correlation = document["correlations"][0]
    assert correlation["window"] == "session"
    assert correlation["gap"] == {
        "count": 1,
        "unit": "Minute",
        "seconds": 60,
        "original": "1m",
    }


def test_session_window_from_rsigma_attributes(convert):
    yaml = (
        BASE
        + "---\n"
        + _correlation(extra="    window: session\n    gap: 1m\n").replace(
            "correlation:",
            "rsigma.window: session\nrsigma.gap: 1m\ncorrelation:",
        )
    )
    document = convert(yaml)
    correlation = document["correlations"][0]
    assert correlation["window"] == "session"
    assert correlation["metadata"]["custom_attributes"] == {
        "rsigma.window": "session",
        "rsigma.gap": "1m",
    }


def test_session_window_through_set_custom_attribute():
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(SetCustomAttributeTransformation("rsigma.window", "session")),
            ProcessingItem(SetCustomAttributeTransformation("rsigma.gap", "1m")),
        ]
    )
    document = _convert(BASE + "---\n" + _correlation(), pipeline=pipeline)
    correlation = document["correlations"][0]
    assert correlation["window"] == "session"
    assert correlation["gap"]["original"] == "1m"


def test_session_window_without_gap_raises(convert):
    with pytest.raises(SigmaValueError, match="window: session requires a gap"):
        convert(BASE + "---\n" + _correlation(extra="    window: session\n"))


def test_non_integral_count_raises(convert):
    with pytest.raises(SigmaValueError, match="non-negative integer"):
        convert(BASE + "---\n" + _correlation(condition="gte: 1.5"))


def test_self_contained_per_rule_documents():
    yaml = BASE + "---\n" + _correlation(extra="    generate: false\n")
    collection = SigmaCollection.from_yaml(yaml)
    backend = RSigmaBackend()
    base, correlation = collection.rules
    assert backend.convert_rule(base) == []
    result = backend.convert_correlation_rule(correlation)
    assert len(result) == 1
    assert result[0]["rules"][0]["metadata"]["title"] == "Base"


def test_no_duplicates_after_merge(convert):
    second = (
        _correlation()
        .replace("22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333")
        .replace("title: Corr", "title: Corr2")
    )
    document = convert(BASE + "---\n" + _correlation() + "---\n" + second)
    assert [rule["metadata"]["title"] for rule in document["rules"]] == ["Base"]


class Spy(Transformation):
    def __init__(self, seen):
        super().__init__()
        self.seen = seen

    def apply(self, rule):
        self.seen.append(rule.title)


def test_pipeline_applied_once_out_of_order():
    yaml = BASE + "---\n" + _correlation()
    collection = SigmaCollection.from_yaml(yaml)
    seen = []
    backend = RSigmaBackend(processing_pipeline=ProcessingPipeline([ProcessingItem(Spy(seen))]))
    backend.init_processing_pipeline()
    base, correlation = collection.rules
    backend.convert_correlation_rule(correlation)
    backend.convert_rule(base)
    assert seen == ["Base", "Corr"]


def test_correlation_over_fully_pruned_rule_raises():
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(["a"])],
            )
        ]
    )
    with pytest.raises(SigmaConversionError, match="fully pruned"):
        _convert(BASE + "---\n" + _correlation(), pipeline=pipeline)


def test_non_session_window_drops_gap_without_mutating_the_rule():
    yaml = BASE + "---\n" + _correlation().replace("correlation:", "rsigma.gap: 1m\ncorrelation:")
    collection = SigmaCollection.from_yaml(yaml)
    first = RSigmaBackend().convert(collection)
    second = RSigmaBackend().convert(collection)
    assert first == second
    correlation = first["correlations"][0]
    assert correlation["window"] == "sliding"
    assert correlation["gap"] is None
    assert "rsigma.gap" not in correlation["metadata"]["custom_attributes"]
    assert collection.rules[1].custom_attributes["rsigma.gap"] == "1m"


BROKEN_BASE = """title: Base
id: 11111111-1111-4111-8111-111111111111
sigma-version: 3
logsource: {product: windows}
detection:
    selection:
        a[foo]: b
    condition: selection
"""


def test_collect_errors_with_a_failing_base_rule():
    seen = []
    backend = RSigmaBackend(
        processing_pipeline=ProcessingPipeline([ProcessingItem(Spy(seen))]),
        collect_errors=True,
    )
    other = BASE.replace("title: Base", "title: Other").replace("1111-4111-8111", "4444-4444-8444")
    output = backend.convert(
        SigmaCollection.from_yaml(BROKEN_BASE + "---\n" + _correlation() + "---\n" + other)
    )
    assert [rule["metadata"]["title"] for rule in output["rules"]] == ["Other"]
    assert output["correlations"] == []
    assert seen == ["Base", "Other"]
    assert [(rule.title, type(error)) for rule, error in backend.errors] == [
        ("Base", SigmaValueError),
        ("Corr", SigmaConversionError),
    ]
    assert "references rule 'Base', which failed to convert" in str(backend.errors[1][1])


def test_failing_base_rule_raises_without_collect_errors():
    with pytest.raises(SigmaValueError, match="unknown array selector"):
        _convert(BROKEN_BASE + "---\n" + _correlation())


def test_identical_rules_without_ids_stay_distinct(convert):
    rule = BASE.replace("id: 11111111-1111-4111-8111-111111111111\n", "")
    document = convert(rule + "---\n" + rule)
    assert [rule["metadata"]["title"] for rule in document["rules"]] == ["Base", "Base"]


def test_base_rule_output_and_referenced_is_merged_once(convert):
    document = convert(BASE + "---\n" + _correlation(extra="    generate: true\n"))
    assert [rule["metadata"]["title"] for rule in document["rules"]] == ["Base"]


def test_postprocessed_documents_merge_without_duplicates():
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(ReplaceQueryTransformation('"field":"a"', '"field":"z"'))
        ]
    )
    document = _convert(BASE + "---\n" + _correlation(extra="    generate: true\n"), pipeline)
    assert [rule["metadata"]["title"] for rule in document["rules"]] == ["Base"]
    assert document["rules"][0]["detections"]["selection"]["AllOf"][0]["field"] == "z"
    assert [correlation["metadata"]["title"] for correlation in document["correlations"]] == [
        "Corr"
    ]
