from datetime import UTC, datetime

import pytest
from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

YAML = """title: Base
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {EventID: 1}
    condition: selection
---
title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: event_count
    rules: [11111111-1111-4111-8111-111111111111]
    group-by: [User]
    timespan: 5m
    condition: {gte: 2}
"""


def test_mixed_naive_and_aware_timestamps():
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(YAML))
    events = [
        Event(
            datetime(2025, 1, 1, 0, 0, 0),
            EventLogSource(product="windows"),
            {"EventID": 1, "User": "alice"},
        ),
        Event(
            datetime(2025, 1, 1, 0, 0, 1, tzinfo=UTC),
            EventLogSource(product="windows"),
            {"EventID": 1, "User": "alice"},
        ),
    ]
    matches = matcher.bulk_match(events)
    assert any(match.rule.title == "Corr" for match in matches)
