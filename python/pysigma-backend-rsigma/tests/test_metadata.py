import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaValueError

from sigma.backends.rsigma import RSigmaBackend

RULE = """title: Meta
id: ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF
name: meta
description: desc
author: me
license: MIT
level: high
status: stable
date: 2024-01-02
modified: 2024-02-03
tags: [attack.t1, foo.bar]
references: [https://example.com]
falsepositives: [none]
fields: [a, b]
related:
    - id: 11111111-1111-4111-8111-111111111111
      type: derived
taxonomy: sigma
scope: [s1]
rsigma.timestamp_field: ts
custom:
    date: 2024-03-04
    uuid: 22222222-2222-4222-8222-222222222222
    nested: {a: 1}
logsource:
    product: windows
    extra: baz
detection:
    selection: {a: b}
    condition: selection
"""


def test_metadata(convert):
    document = convert(RULE)
    metadata = document["rules"][0]["metadata"]
    assert metadata["title"] == "Meta"
    assert metadata["id"] == "abcdefab-cdef-4abc-8def-abcdefabcdef"
    assert metadata["name"] == "meta"
    assert metadata["description"] == "desc"
    assert metadata["author"] == "me"
    assert metadata["license"] == "MIT"
    assert metadata["level"] == "high"
    assert metadata["status"] == "stable"
    assert metadata["date"] == "2024-01-02"
    assert metadata["modified"] == "2024-02-03"
    assert metadata["tags"] == ["attack.t1", "foo.bar"]
    assert metadata["references"] == ["https://example.com"]
    assert metadata["falsepositives"] == ["none"]
    assert metadata["fields"] == ["a", "b"]
    assert metadata["related"] == [
        {"id": "11111111-1111-4111-8111-111111111111", "relation_type": "derived"}
    ]
    assert metadata["taxonomy"] is None
    assert metadata["scope"] == ["s1"]
    assert metadata["schema_affinity"] is None
    assert metadata["custom_attributes"]["rsigma.timestamp_field"] == "ts"
    assert metadata["custom_attributes"]["custom"] == {
        "date": "2024-03-04",
        "uuid": "22222222-2222-4222-8222-222222222222",
        "nested": {"a": 1},
    }


def test_logsource_custom_attributes(convert):
    document = convert(RULE)
    assert document["rules"][0]["logsource"] == {
        "category": None,
        "product": "windows",
        "service": None,
        "definition": None,
        "extra": "baz",
    }


def test_non_json_custom_attribute_raises():
    collection = SigmaCollection.from_yaml(
        """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""
    )
    collection.rules[0].custom_attributes["bad"] = object()
    with pytest.raises(SigmaValueError, match="custom attribute 'bad' is not JSON-serializable"):
        RSigmaBackend().convert(collection)
