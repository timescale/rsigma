import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaValueError
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    ChangeLogsourceTransformation,
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    SetCustomAttributeTransformation,
    SetStateTransformation,
)

from sigma.backends.rsigma import RSigmaBackend

RULE = """title: T
logsource: {product: windows}
detection:
    selection: {a: b, keep: c}
    condition: selection
"""


def _convert(pipeline):
    return RSigmaBackend(processing_pipeline=pipeline).convert(SigmaCollection.from_yaml(RULE))


def test_field_name_mapping():
    document = _convert(
        ProcessingPipeline([ProcessingItem(FieldMappingTransformation({"a": "b"}))])
    )
    fields = [item["field"] for item in document["rules"][0]["detections"]["selection"]["AllOf"]]
    assert fields == ["b", "keep"]


def test_one_to_many_mapping():
    document = _convert(
        ProcessingPipeline([ProcessingItem(FieldMappingTransformation({"a": ["b", "c"]}))])
    )
    detection = document["rules"][0]["detections"]["selection"]
    assert detection["And"][0]["AnyOf"][0]["AllOf"][0]["field"] == "b"
    assert detection["And"][0]["AnyOf"][1]["AllOf"][0]["field"] == "c"


def test_add_condition():
    document = _convert(
        ProcessingPipeline([ProcessingItem(AddConditionTransformation({"x": "y"}))])
    )
    assert "_cond_1" in document["rules"][0]["detections"]
    assert document["rules"][0]["conditions"] == [
        {"And": [{"Detection": "_cond_1"}, {"Detection": "selection"}]}
    ]


def test_drop_detection_item():
    document = _convert(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(["a"])],
                )
            ]
        )
    )
    fields = [item["field"] for item in document["rules"][0]["detections"]["selection"]["AllOf"]]
    assert fields == ["keep"]


def test_change_logsource():
    document = _convert(
        ProcessingPipeline([ProcessingItem(ChangeLogsourceTransformation(product="linux"))])
    )
    assert document["rules"][0]["logsource"]["product"] == "linux"


def test_set_custom_attribute():
    document = _convert(
        ProcessingPipeline(
            [ProcessingItem(SetCustomAttributeTransformation("rsigma.timestamp_field", "ts"))]
        )
    )
    assert document["rules"][0]["metadata"]["custom_attributes"]["rsigma.timestamp_field"] == "ts"


def test_set_state_becomes_pipeline_state_attribute():
    document = _convert(
        ProcessingPipeline([ProcessingItem(SetStateTransformation("table", "proc"))])
    )
    assert document["rules"][0]["metadata"]["custom_attributes"]["rsigma.pipeline_state"] == {
        "table": "proc"
    }


def test_rule_pipeline_state_attribute_wins():
    yaml = RULE.replace(
        "logsource: {product: windows}",
        "logsource: {product: windows}\nrsigma.pipeline_state: {table: rule}",
    )
    document = RSigmaBackend(
        processing_pipeline=ProcessingPipeline(
            [ProcessingItem(SetStateTransformation("table", "proc"))]
        )
    ).convert(SigmaCollection.from_yaml(yaml))
    assert document["rules"][0]["metadata"]["custom_attributes"]["rsigma.pipeline_state"] == {
        "table": "rule"
    }


def test_non_json_state_raises():
    pipeline = ProcessingPipeline([ProcessingItem(SetStateTransformation("bad", object()))])
    with pytest.raises(SigmaValueError, match="custom attribute 'bad' is not JSON-serializable"):
        _convert(pipeline)
