from datetime import UTC, datetime, timedelta

import pytest
import yaml
from conformance_helpers import expectations_path, summary
from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine


def _matchers(yaml_text, **kwargs):
    collection = SigmaCollection.from_yaml(yaml_text)
    return SigmaMatcher(collection), RSigmaMatcher(collection, **kwargs)


def _event(data, *, logsource=None, timestamp=None, raw=None):
    return Event(
        timestamp or datetime(2025, 1, 1, tzinfo=UTC),
        logsource or EventLogSource(product="windows"),
        data,
        raw=raw,
    )


def _run(factory, events):
    try:
        return summary(factory().bulk_match(events))
    except Exception as error:  # noqa: BLE001
        return [f"error:{type(error).__name__}"]


def _check(name, yaml_text, events, **kwargs):
    expected = yaml.safe_load(expectations_path().read_text())
    collection = SigmaCollection.from_yaml(yaml_text)
    left = _run(lambda: SigmaMatcher(collection), events)
    right = _run(lambda: RSigmaMatcher(collection, **kwargs), events)
    if name in expected:
        assert left != right, name
    else:
        assert left == right, name


def test_event_and_raw_handling():
    _check(
        "event-raw",
        """title: T
logsource: {product: windows}
detection:
    keywords: ['*powershell*']
    condition: keywords
""",
        [_event({"CommandLine": "powershell"}, raw="raw powershell text")],
    )


def test_logsource_dispatch():
    _check(
        "logsource-dispatch",
        """title: T
logsource: {product: windows}
detection:
    selection: {A: 1}
    condition: selection
""",
        [
            _event({"A": 1}, logsource=EventLogSource(product="windows")),
            _event({"A": 1}, logsource=EventLogSource(product="linux")),
            _event({"A": 1}, logsource=EventLogSource()),
        ],
    )


def test_strings_and_wildcards():
    _check(
        "strings-wildcards",
        """title: T
logsource: {product: windows}
detection:
    selection:
        CommandLine|contains: evil
    condition: selection
""",
        [_event({"CommandLine": "a evil b"}), _event({"CommandLine": "good"})],
    )


def test_cased_numeric_bool_null_exists_cidr_fieldref_regex():
    cases = [
        ("CommandLine|cased: Evil", {"CommandLine": "Evil"}),
        ("Count|gt: 5", {"Count": 6}),
        ("Flag: true", {"Flag": True}),
        ("Field: null", {"Field": None}),
        ("Field|exists: true", {"Field": "x"}),
        ("Ip|cidr: '10.0.0.0/8'", {"Ip": "10.1.2.3"}),
        ("User|fieldref: Target", {"User": "bob", "Target": "bob"}),
        ("Value|re|i: '^a.*b$'", {"Value": "AB"}),
    ]
    for line, data in cases:
        _check(
            f"value-{line}",
            f"""title: T
logsource: {{product: windows}}
detection:
    selection:
        {line}
    condition: selection
""",
            [_event(data)],
        )


def test_encodings_and_windash():
    cases = [
        ("CommandLine|base64|contains: evil", {"CommandLine": "ZXZpbA=="}),
        ("CommandLine|wide|contains: evil", {"CommandLine": "e\x00v\x00i\x00l\x00"}),
        ("CommandLine|windash|contains: -x", {"CommandLine": "/x"}),
    ]
    for line, data in cases:
        _check(
            f"encoding-{line}",
            f"""title: T
logsource: {{product: windows}}
detection:
    selection:
        {line}
    condition: selection
""",
            [_event(data)],
        )


def test_all_and_neq():
    _check(
        "all",
        """title: T
logsource: {product: windows}
detection:
    selection:
        CommandLine|contains|all: [evil, bad]
    condition: selection
""",
        [_event({"CommandLine": "evil bad"})],
    )
    _check(
        "neq",
        """title: T
logsource: {product: windows}
detection:
    selection:
        Count|neq: 5
    condition: selection
""",
        [_event({"Count": 4})],
    )


def test_timestamp_part():
    _check(
        "timestamp-part",
        """title: T
logsource: {product: windows}
detection:
    selection:
        Timestamp|hour: 3
    condition: selection
""",
        [_event({"Timestamp": "2025-01-01T03:30:00Z"})],
    )


def test_expand():
    _check(
        "expand",
        r"""title: T
logsource: {product: windows}
detection:
    selection:
        Path|expand: 'C:\\Users\\%user%\\x'
    condition: selection
""",
        [_event({"Path": "C:\\Users\\alice\\x", "user": "alice"})],
    )


def test_nested_and_dotted_fields():
    _check(
        "nested-fields",
        """title: T
logsource: {product: windows}
detection:
    selection:
        a.b: c
    condition: selection
""",
        [_event({"a": {"b": "c"}})],
    )


def test_array_paths():
    _check(
        "array-paths",
        """title: T
sigma-version: 3
logsource: {product: windows}
detection:
    selection:
        connections[any].ip|cidr: '10.0.0.0/8'
    condition: selection
""",
        [_event({"connections": [{"ip": "10.1.2.3"}]})],
    )


def test_n_of_selector():
    _check(
        "n-of-selector",
        """title: T
logsource: {product: windows}
detection:
    selection_a: {A: 1}
    selection_b: {B: 2}
    selection_c: {C: 3}
    condition: 2 of selection_*
""",
        [_event({"A": 1, "B": 2})],
    )


CORRELATION = """title: Base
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


def _auth_event(seconds):
    return _event(
        {"EventID": 1, "User": "alice"},
        timestamp=datetime(2025, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds),
    )


def test_correlation_event_count():
    _check("correlation-event-count", CORRELATION, [_auth_event(0), _auth_event(1)])


def test_correlation_temporal():
    yaml_text = """title: A
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {A: 1}
    condition: selection
---
title: B
id: 33333333-3333-4333-8333-333333333333
logsource: {product: windows}
detection:
    selection: {B: 2}
    condition: selection
---
title: Corr
id: 22222222-2222-4222-8222-222222222222
correlation:
    type: temporal
    rules: [11111111-1111-4111-8111-111111111111, 33333333-3333-4333-8333-333333333333]
    group-by: [User]
    timespan: 5m
    condition: {gte: 2}
"""
    _check(
        "correlation-temporal",
        yaml_text,
        [
            _event({"A": 1, "User": "alice"}, timestamp=datetime(2025, 1, 1, tzinfo=UTC)),
            _event({"B": 2, "User": "alice"}, timestamp=datetime(2025, 1, 1, 0, 0, 1, tzinfo=UTC)),
        ],
    )


def test_out_of_order_and_window_boundaries():
    _check("out-of-order", CORRELATION, [_auth_event(1), _auth_event(0)])
    _check("window-inside", CORRELATION, [_auth_event(0), _auth_event(299)])
    _check("window-outside", CORRELATION, [_auth_event(0), _auth_event(301)])


def test_state_caps():
    _check("state-caps", CORRELATION, [_auth_event(i) for i in range(3)], max_correlation_state=3)


def test_repeated_emission():
    _check("repeated-emission", CORRELATION, [_auth_event(i) for i in range(4)])


def test_missing_field_numeric():
    _check(
        "missing-field-numeric",
        """title: T
logsource: {product: windows}
detection:
    selection:
        Count|gt: 5
    condition: selection
""",
        [_event({})],
    )


def test_subsecond_timestamps():
    _check(
        "subsecond",
        CORRELATION,
        [
            _event(
                {"EventID": 1, "User": "alice"},
                timestamp=datetime(2025, 1, 1, 0, 0, 0, 500000, tzinfo=UTC),
            ),
            _event(
                {"EventID": 1, "User": "alice"},
                timestamp=datetime(2025, 1, 1, 0, 0, 1, 500000, tzinfo=UTC),
            ),
        ],
    )
