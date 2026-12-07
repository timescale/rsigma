import pytest
from helpers import make_event
from sigma.collection import SigmaCollection
from sigma.matching import EventLogSource
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    ChangeLogsourceTransformation,
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    Transformation,
)
from sigma.rule.detection import SigmaDetectionItem
from sigma.types import SigmaString

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

RULE = """title: T
logsource: {product: windows}
detection:
    selection:
        CommandLine|contains: evil
        keep: value
    condition: selection
"""


def _matcher(pipeline, **kwargs):
    return RSigmaMatcher(SigmaCollection.from_yaml(RULE), pipeline=pipeline, **kwargs)


def test_field_name_mapping():
    matcher = _matcher(
        ProcessingPipeline([ProcessingItem(FieldMappingTransformation({"CommandLine": "Cmd"}))])
    )
    assert len(matcher.match(make_event({"Cmd": "evil", "keep": "value"}))) == 1


def test_one_to_many_mapping():
    matcher = _matcher(
        ProcessingPipeline(
            [ProcessingItem(FieldMappingTransformation({"CommandLine": ["Cmd", "Process"]}))]
        )
    )
    assert len(matcher.match(make_event({"Cmd": "evil", "keep": "value"}))) == 1


def test_add_condition():
    matcher = _matcher(
        ProcessingPipeline([ProcessingItem(AddConditionTransformation({"User": "alice"}))])
    )
    assert (
        len(matcher.match(make_event({"CommandLine": "evil", "keep": "value", "User": "alice"})))
        == 1
    )
    assert matcher.match(make_event({"CommandLine": "evil", "keep": "value", "User": "bob"})) == []


def test_drop_detection_item():
    matcher = _matcher(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(["keep"])],
                )
            ]
        )
    )
    assert len(matcher.match(make_event({"CommandLine": "evil"}))) == 1


def test_change_logsource():
    matcher = _matcher(
        ProcessingPipeline([ProcessingItem(ChangeLogsourceTransformation(product="linux"))])
    )
    assert (
        len(
            matcher.match(
                make_event(
                    {"CommandLine": "evil", "keep": "value"},
                    logsource=EventLogSource(product="linux"),
                )
            )
        )
        == 1
    )
    assert matcher.match(make_event({"CommandLine": "evil", "keep": "value"})) == []


class AddItem(Transformation):
    def apply(self, rule):
        detection = rule.detection.detections["selection"]
        detection.detection_items.append(SigmaDetectionItem("User", [], [SigmaString("alice")]))


def test_custom_transformation():
    matcher = _matcher(ProcessingPipeline([ProcessingItem(AddItem())]))
    assert (
        len(matcher.match(make_event({"CommandLine": "evil", "keep": "value", "User": "alice"})))
        == 1
    )
    assert matcher.match(make_event({"CommandLine": "evil", "keep": "value", "User": "bob"})) == []
