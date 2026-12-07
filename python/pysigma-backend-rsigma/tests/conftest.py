import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from sigma.collection import SigmaCollection

from sigma.backends.rsigma import RSigmaBackend

SCHEMA_PATH = (
    Path(__file__).resolve().parents[3]
    / "crates"
    / "rsigma-ir"
    / "schema"
    / "ir-document.schema.json"
)
_SCHEMA = json.loads(SCHEMA_PATH.read_text())
_VALIDATOR = jsonschema.validators.validator_for(_SCHEMA)(_SCHEMA)


def _bindings_installed() -> bool:
    try:
        import rsigma  # noqa: F401
    except ImportError:
        return False
    return True


def pytest_runtest_setup(item):
    if item.get_closest_marker("engine") is not None and not _bindings_installed():
        pytest.skip('rsigma bindings are not installed; install "pysigma-backend-rsigma[engine]"')


def validate_document(document: Any) -> None:
    if isinstance(document, list):
        for item in document:
            validate_document(item)
    elif isinstance(document, dict) and document.get("format") == "rsigma-ir":
        _VALIDATOR.validate(document)


@pytest.fixture(autouse=True)
def _validate_every_document(monkeypatch):
    original = RSigmaBackend.finalize_query_default

    def checked(self, rule, query, index, state):
        document = original(self, rule, query, index, state)
        validate_document(document)
        return document

    monkeypatch.setattr(RSigmaBackend, "finalize_query_default", checked)


@pytest.fixture
def backend():
    return RSigmaBackend()


@pytest.fixture
def convert(backend):
    def run(yaml, pipeline=None, fmt="default"):
        backend = RSigmaBackend(processing_pipeline=pipeline)
        result = backend.convert(SigmaCollection.from_yaml(yaml), fmt)
        if isinstance(result, str):
            result = json.loads(result)
        validate_document(result)
        return result

    return run


def single_matcher(document):
    rule = document["rules"][0]
    detection = rule["detections"]["selection"]
    if "AllOf" in detection:
        return detection["AllOf"][0]["matcher"]
    if "AnyOf" in detection:
        return detection["AnyOf"][0]["matcher"]
    return detection
