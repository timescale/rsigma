import pytest
from helpers import make_event, rule
from sigma.collection import SigmaCollection

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

CASES = [
    (
        "contains",
        "CommandLine|contains: evil",
        {"CommandLine": "a evil b"},
        {"CommandLine": "good"},
    ),
    (
        "startswith",
        "CommandLine|startswith: evil",
        {"CommandLine": "evil x"},
        {"CommandLine": "x evil"},
    ),
    (
        "endswith",
        "CommandLine|endswith: evil",
        {"CommandLine": "x evil"},
        {"CommandLine": "evil x"},
    ),
    ("cased", "CommandLine|cased: Evil", {"CommandLine": "Evil"}, {"CommandLine": "evil"}),
    (
        "all",
        "CommandLine|contains|all: [evil, bad]",
        {"CommandLine": "evil bad"},
        {"CommandLine": "evil"},
    ),
    (
        "base64",
        "CommandLine|base64|contains: evil",
        {"CommandLine": "ZXZpbA=="},
        {"CommandLine": "evil"},
    ),
    (
        "base64offset",
        "CommandLine|base64offset|contains: evil",
        {"CommandLine": "ZXZpb"},
        {"CommandLine": "evil"},
    ),
    (
        "wide",
        "CommandLine|wide|contains: evil",
        {"CommandLine": "e\x00v\x00i\x00l\x00"},
        {"CommandLine": "evil"},
    ),
    (
        "utf16",
        "CommandLine|utf16|contains: evil",
        {"CommandLine": "\ufeffe\x00v\x00i\x00l\x00"},
        {"CommandLine": "evil"},
    ),
    (
        "utf16be",
        "CommandLine|utf16be|contains: evil",
        {"CommandLine": "\xfe\xff\x00e\x00v\x00i\x00l"},
        {"CommandLine": "evil"},
    ),
    (
        "utf16le",
        "CommandLine|utf16le|contains: evil",
        {"CommandLine": "e\x00v\x00i\x00l\x00"},
        {"CommandLine": "evil"},
    ),
    ("windash", "CommandLine|windash|contains: -x", {"CommandLine": "/x"}, {"CommandLine": "x"}),
    ("re", "Value|re: '^a.*b$'", {"Value": "ab"}, {"Value": "ac"}),
    ("i", "Value|re|i: '^a.*b$'", {"Value": "AB"}, {"Value": "ac"}),
    ("ignorecase", "Value|re|ignorecase: '^a.*b$'", {"Value": "AB"}, {"Value": "ac"}),
    ("m", "Value|re|m: '^a$'", {"Value": "x\na\n"}, {"Value": "x"}),
    ("multiline", "Value|re|multiline: '^a$'", {"Value": "x\na\n"}, {"Value": "x"}),
    ("s", "Value|re|s: '^a.*b$'", {"Value": "a\nb"}, {"Value": "a"}),
    ("dotall", "Value|re|dotall: '^a.*b$'", {"Value": "a\nb"}, {"Value": "a"}),
    ("cidr", "Ip|cidr: '10.0.0.0/8'", {"Ip": "10.1.2.3"}, {"Ip": "192.168.1.1"}),
    ("gt", "Count|gt: 5", {"Count": 6}, {"Count": 5}),
    ("gte", "Count|gte: 5", {"Count": 5}, {"Count": 4}),
    ("lt", "Count|lt: 5", {"Count": 4}, {"Count": 5}),
    ("lte", "Count|lte: 5", {"Count": 5}, {"Count": 6}),
    ("neq", "Count|neq: 5", {"Count": 4}, {"Count": 5}),
    ("exists", "Field|exists: true", {"Field": "x"}, {}),
    (
        "fieldref",
        "User|fieldref: Target",
        {"User": "bob", "Target": "bob"},
        {"User": "bob", "Target": "alice"},
    ),
    (
        "expand",
        r"Path|expand: 'C:\\Users\\%user%\\x'",
        {"Path": "C:\\Users\\alice\\x", "user": "alice"},
        {"Path": "C:\\Users\\bob\\x", "user": "alice"},
    ),
    (
        "hour",
        "Timestamp|hour: 3",
        {"Timestamp": "2025-01-01T03:30:00Z"},
        {"Timestamp": "2025-01-01T04:30:00Z"},
    ),
    (
        "day",
        "Timestamp|day: 1",
        {"Timestamp": "2025-01-01T03:30:00Z"},
        {"Timestamp": "2025-01-02T03:30:00Z"},
    ),
    (
        "week",
        "Timestamp|week: 1",
        {"Timestamp": "2025-01-01T03:30:00Z"},
        {"Timestamp": "2025-02-01T03:30:00Z"},
    ),
    (
        "month",
        "Timestamp|month: 1",
        {"Timestamp": "2025-01-01T03:30:00Z"},
        {"Timestamp": "2025-02-01T03:30:00Z"},
    ),
    (
        "year",
        "Timestamp|year: 2025",
        {"Timestamp": "2025-01-01T03:30:00Z"},
        {"Timestamp": "2024-01-01T03:30:00Z"},
    ),
    (
        "minute",
        "Timestamp|minute: 30",
        {"Timestamp": "2025-01-01T03:30:00Z"},
        {"Timestamp": "2025-01-01T03:31:00Z"},
    ),
]


@pytest.mark.parametrize("name,line,matching,non_matching", CASES)
def test_modifier(name, line, matching, non_matching):
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(rule(line)))
    assert len(matcher.match(make_event(matching))) == 1, name
    assert matcher.match(make_event(non_matching)) == [], name
