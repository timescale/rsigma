import pytest
from helpers import make_event, rule
from sigma.collection import SigmaCollection
from sigma.matching import EventLogSource

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

YAML = """title: A
logsource: {product: windows}
detection:
    selection: {A: 1}
    condition: selection
---
title: B
logsource: {product: windows}
detection:
    selection: {B: 2}
    condition: selection
"""


def test_strict_and_conflict_modes():
    for mode in ("strict", "conflict"):
        matcher = RSigmaMatcher(SigmaCollection.from_yaml(rule("A: 1")), logsource_mode=mode)
        assert (
            len(matcher.match(make_event({"A": 1}, logsource=EventLogSource(product="windows"))))
            == 1
        )
        assert matcher.match(make_event({"A": 1}, logsource=EventLogSource(product="linux"))) == []


def test_empty_logsource():
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(rule("A: 1")))
    assert matcher.match(make_event({"A": 1}, logsource=EventLogSource())) == []


class Narrow(RSigmaMatcher):
    def get_matchers(self, logsource):
        return super().get_matchers(logsource)[:1]


def test_subclass_can_narrow_dispatch():
    matcher = Narrow(SigmaCollection.from_yaml(YAML))
    matches = matcher.match(make_event({"A": 1, "B": 2}))
    assert [match.rule.title for match in matches] == ["A"]
