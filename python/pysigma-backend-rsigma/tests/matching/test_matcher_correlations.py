from datetime import UTC, datetime, timedelta

import pytest
from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

BASE = """title: Base
id: 11111111-1111-4111-8111-111111111111
logsource: {{product: windows}}
detection:
    selection:
        {field}: {value}
    condition: selection
"""


def _correlation(type_, rules, field=None, gte=2, extra=""):
    condition = ""
    if field is not None:
        condition += f"        field: {field}\n"
    condition += f"        gte: {gte}\n"
    return f"""title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: {type_}
    rules: [{rules}]
    group-by: [User]
    timespan: 5m
{extra}    condition:
{condition}"""


def _events(data):
    return [
        Event(
            datetime(2025, 1, 1, 0, 0, index, tzinfo=UTC),
            EventLogSource(product="windows"),
            item,
        )
        for index, item in enumerate(data)
    ]


CASES = {
    "event_count": (
        BASE.format(field="EventID", value=1)
        + "---\n"
        + _correlation("event_count", "11111111-1111-4111-8111-111111111111"),
        [{"EventID": 1, "User": "alice"}, {"EventID": 1, "User": "alice"}],
    ),
    "value_count": (
        BASE.format(field="User", value="alice")
        + "---\n"
        + _correlation("value_count", "11111111-1111-4111-8111-111111111111", field="Target"),
        [{"User": "alice", "Target": "a"}, {"User": "alice", "Target": "b"}],
    ),
    "value_sum": (
        BASE.format(field="Amount", value=10)
        + "---\n"
        + _correlation("value_sum", "11111111-1111-4111-8111-111111111111", field="Amount", gte=20),
        [{"Amount": 10, "User": "alice"}, {"Amount": 10, "User": "alice"}],
    ),
    "value_avg": (
        BASE.format(field="Amount", value=10)
        + "---\n"
        + _correlation("value_avg", "11111111-1111-4111-8111-111111111111", field="Amount", gte=10),
        [{"Amount": 10, "User": "alice"}, {"Amount": 10, "User": "alice"}],
    ),
    "value_percentile": (
        BASE.format(field="Amount", value=10)
        + "---\n"
        + _correlation(
            "value_percentile",
            "11111111-1111-4111-8111-111111111111",
            field="Amount",
            gte=10,
            extra="    percentile: 95\n",
        ),
        [{"Amount": 10, "User": "alice"}, {"Amount": 10, "User": "alice"}],
    ),
    "value_median": (
        BASE.format(field="Amount", value=10)
        + "---\n"
        + _correlation(
            "value_median", "11111111-1111-4111-8111-111111111111", field="Amount", gte=10
        ),
        [{"Amount": 10, "User": "alice"}, {"Amount": 10, "User": "alice"}],
    ),
    "temporal": (
        BASE.format(field="A", value=1)
        + "---\n"
        + BASE.format(field="B", value=2)
        .replace("11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333")
        .replace("title: Base", "title: Base2")
        + "---\n"
        + _correlation(
            "temporal",
            "11111111-1111-4111-8111-111111111111, 33333333-3333-4333-8333-333333333333",
        ),
        [{"A": 1, "User": "alice"}, {"B": 2, "User": "alice"}],
    ),
    "temporal_ordered": (
        BASE.format(field="A", value=1)
        + "---\n"
        + BASE.format(field="B", value=2)
        .replace("11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333")
        .replace("title: Base", "title: Base2")
        + "---\n"
        + _correlation(
            "temporal_ordered",
            "11111111-1111-4111-8111-111111111111, 33333333-3333-4333-8333-333333333333",
        ),
        [{"A": 1, "User": "alice"}, {"B": 2, "User": "alice"}],
    ),
}


@pytest.mark.parametrize("type_", sorted(CASES))
def test_all_correlation_types(type_):
    yaml, data = CASES[type_]
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(yaml))
    matches = matcher.bulk_match(_events(data))
    correlations = [match for match in matches if match.rule.title == "Corr"]
    assert correlations
    assert correlations[-1].group_values == {"User": "alice"}
    assert correlations[-1].events


def test_link_by_name_and_uuid():
    yaml = """title: Base
name: base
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
    rules: [base]
    group-by: [User]
    timespan: 5m
    condition: {gte: 2}
---
title: Corr2
id: 33333333-3333-4333-8333-333333333333
correlation:
    type: event_count
    rules: [11111111-1111-4111-8111-111111111111]
    group-by: [User]
    timespan: 5m
    condition: {gte: 2}
"""
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(yaml))
    matches = matcher.bulk_match(_events([{"EventID": 1, "User": "alice"}] * 2))
    titles = {match.rule.title for match in matches}
    assert {"Corr", "Corr2"} <= titles


def test_emit_detections_false():
    yaml = (
        BASE.format(field="EventID", value=1)
        + "---\n"
        + _correlation("event_count", "11111111-1111-4111-8111-111111111111")
    )
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(yaml), emit_detections=False)
    matches = matcher.bulk_match(_events([{"EventID": 1, "User": "alice"}] * 2))
    assert all(match.rule.title != "Base" for match in matches)
    assert any(match.rule.title == "Corr" for match in matches)


def test_future_timestamps():
    yaml = (
        BASE.format(field="EventID", value=1)
        + "---\n"
        + _correlation("event_count", "11111111-1111-4111-8111-111111111111")
    )
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(yaml))
    future = datetime(2030, 1, 1, tzinfo=UTC)
    events = [
        Event(future, EventLogSource(product="windows"), {"EventID": 1, "User": "alice"}),
        Event(
            future + timedelta(seconds=1),
            EventLogSource(product="windows"),
            {"EventID": 1, "User": "alice"},
        ),
    ]
    assert any(match.rule.title == "Corr" for match in matcher.bulk_match(events))


def test_group_values_absent_key_is_none():
    yaml = (
        BASE.format(field="EventID", value=1)
        + "---\n"
        + _correlation("event_count", "11111111-1111-4111-8111-111111111111")
    )
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(yaml))
    matches = matcher.bulk_match(_events([{"EventID": 1}, {"EventID": 1}]))
    correlations = [match for match in matches if match.rule.title == "Corr"]
    assert correlations
    assert correlations[-1].group_values == {"User": None}
