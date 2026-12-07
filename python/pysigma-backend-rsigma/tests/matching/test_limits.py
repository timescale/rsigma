import pytest
from helpers import rule
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

CORRELATION = """title: Base
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: event_count
    rules: [11111111-1111-4111-8111-111111111111]
    group-by: [User]
    timespan: 5m
    condition: {gte: 100}
"""


@pytest.mark.parametrize("value", [0, -1, 1.5, True])
def test_invalid_max_correlation_state(value):
    with pytest.raises(SigmaConfigurationError):
        RSigmaMatcher(SigmaCollection.from_yaml(rule("a: b")), max_correlation_state=value)


@pytest.mark.parametrize("value", [0, -1, 1.5, True])
def test_invalid_max_correlation_groups(value):
    with pytest.raises(SigmaConfigurationError):
        RSigmaMatcher(SigmaCollection.from_yaml(rule("a: b")), max_correlation_groups=value)


def test_threshold_above_limit_raises():
    with pytest.raises(SigmaConfigurationError, match="threshold 100"):
        RSigmaMatcher(SigmaCollection.from_yaml(CORRELATION), max_correlation_state=10)


def test_threshold_above_limit_collect_errors():
    matcher = RSigmaMatcher(
        SigmaCollection.from_yaml(CORRELATION), max_correlation_state=10, collect_errors=True
    )
    assert [(error.rule.title, error.phase) for error in matcher.errors] == [("Corr", "compile")]
