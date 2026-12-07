import json
import tomllib
from pathlib import Path

import jsonschema
import pytest
from sigma.collection import SigmaCollection

from sigma.backends.rsigma import RSigmaBackend
from sigma.backends.rsigma._document import IR_SCHEMA_VERSION

SCHEMA_PATH = (
    Path(__file__).resolve().parents[3]
    / "crates"
    / "rsigma-ir"
    / "schema"
    / "ir-document.schema.json"
)
ROOT_CARGO = Path(__file__).resolve().parents[3] / "Cargo.toml"

RULES = [
    """title: Simple
id: 11111111-1111-4111-8111-111111111111
logsource: {product: windows}
detection:
    selection: {CommandLine|contains: whoami}
    condition: selection
""",
    """title: Keywords
logsource: {product: windows}
detection:
    keywords: [a, '*b*']
    condition: keywords
""",
    """title: Selector
logsource: {product: windows}
detection:
    selection_a: {a: b}
    selection_b: {c: d}
    condition: 2 of selection_*
""",
    """title: Arrays
sigma-version: 3
logsource: {product: windows}
detection:
    selection:
        connections[any].ip|cidr: '10.0.0.0/8'
    condition: selection
""",
    """title: Base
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
    condition: {gte: 2}
""",
]


@pytest.fixture(scope="session")
def schema():
    return json.loads(SCHEMA_PATH.read_text())


@pytest.fixture(scope="session")
def documents():
    result = []
    for yaml in RULES:
        result.append(RSigmaBackend().convert(SigmaCollection.from_yaml(yaml)))
    return result


def test_documents_validate(schema, documents):
    for document in documents:
        jsonschema.validate(document, schema)


def test_misspelled_key_fails(schema, documents):
    document = json.loads(json.dumps(documents[0]))
    document["rules"][0]["extra"] = 1
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(document, schema)


def test_schema_version_matches(schema):
    assert schema["properties"]["ir_schema_version"]["const"] == IR_SCHEMA_VERSION


def test_package_version_matches_workspace():
    project = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    workspace = tomllib.loads(ROOT_CARGO.read_text())
    version = workspace["workspace"]["package"]["version"]
    assert project["project"]["version"] == version
    extras = project["project"]["optional-dependencies"]
    assert extras["engine"] == [f"rsigma=={version}"]
    assert extras["cli"] == [f"rsigma-cli=={version}"]
