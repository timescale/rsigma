import json
import subprocess
import tempfile
from pathlib import Path

import pytest
from cli_helpers import fixtures_dir, rsigma_bin
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    QueryExpressionPlaceholderTransformation,
)

from sigma.backends.rsigma import RSigmaBackend

EVENTS = {
    "whoami": [{"Image": "C:\\Windows\\System32\\whoami.exe"}],
    "selector_overlap": [{"A": 1, "B": 2}, {"A": 1}],
    "array_paths": [{"connections": [{"ip": "10.1.2.3"}]}],
    "regex_flags": [{"Value": "a\nb"}],
    "fieldref": [
        {"User": "Bob", "Target": "bob"},
        {"User": "Bob", "Target": "alice"},
    ],
    "numeric_and_cidr": [
        {"Count": 6, "Ip": "10.1.2.3"},
        {"Count": 5, "Ip": "10.1.2.3"},
        {"Count": 6, "Ip": "192.168.1.1"},
    ],
    "neq": [{"Count": 4}, {"Count": 5}],
    "keywords": [{"CommandLine": "powershell whoami"}],
    "modifiers": [
        {
            "CommandLine": "cmd d2hvYW1p -x",
            "Image": "C:\\Windows\\System32\\c\u0000m\u0000d\u0000.\u0000e\u0000x\u0000e\u0000",
        }
    ],
    "event_count": [
        {
            "EventID": 4625,
            "TargetUserName": "alice",
            "@timestamp": f"2025-01-01T00:00:{index:02d}Z",
        }
        for index in range(10)
    ],
    "filter": [
        {"EventID": 1, "User": "bob"},
        {"EventID": 1, "User": "admin"},
        {"EventID": 2, "User": "bob"},
    ],
    "filter_selector": [
        {"EventID": 1, "User": "bob"},
        {"EventID": 1, "User": "admin"},
        {"EventID": 1, "User": "system"},
        {"EventID": 2, "User": "bob"},
    ],
}


def _eval(binary, rules, events, pipeline=None):
    command = [
        binary,
        "engine",
        "eval",
        "--rules",
        str(rules),
        "--output-format",
        "ndjson",
        "--quiet",
        "--emit-detections",
    ]
    if pipeline is not None:
        command.extend(["-p", str(pipeline)])
    result = subprocess.run(
        command,
        check=False,
        input="\n".join(json.dumps(event) for event in events) + "\n",
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (command, result.stderr)
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def _summary(results):
    detections = []
    correlations = []
    for result in results:
        if "correlation_type" in result:
            correlations.append(
                json.dumps(
                    {
                        "title": result.get("rule_title"),
                        "type": result["correlation_type"],
                        "group": result.get("group_key"),
                        "value": result.get("aggregated_value"),
                    },
                    sort_keys=True,
                )
            )
        else:
            selections = sorted(
                selection
                for selection in result.get("matched_selections", [])
                if not selection.startswith("_")
            )
            detections.append(
                json.dumps(
                    {
                        "title": result.get("rule_title"),
                        "id": result.get("rule_id"),
                        "selections": selections,
                    },
                    sort_keys=True,
                )
            )
    return sorted(detections), sorted(correlations)


@pytest.mark.cli
@pytest.mark.parametrize("name", sorted(EVENTS))
def test_behavioral_parity(name):
    binary = rsigma_bin()
    fixture = fixtures_dir() / f"{name}.yml"
    collection = SigmaCollection.from_yaml(fixture.read_text())
    document = RSigmaBackend().convert(collection)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(document, handle)
        document_path = handle.name
    try:
        yaml_results = _eval(binary, fixture, EVENTS[name])
        document_results = _eval(binary, document_path, EVENTS[name])
    finally:
        Path(document_path).unlink(missing_ok=True)
    assert _summary(yaml_results) == _summary(document_results)


@pytest.mark.cli
def test_filter_selector_document_loads_and_excludes():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "filter_selector.yml"
    document = RSigmaBackend().convert(SigmaCollection.from_yaml(fixture.read_text()))
    assert {"Pattern": "_filt_1_filter_*"} in [
        condition["Not"]["Selector"]["pattern"]
        for condition in document["rules"][0]["conditions"][0]["And"]
        if "Not" in condition
    ]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(document, handle)
        document_path = handle.name
    try:
        results = _eval(binary, document_path, EVENTS["filter_selector"])
    finally:
        Path(document_path).unlink(missing_ok=True)
    assert [result["rule_title"] for result in results] == ["Base"]


@pytest.mark.cli
def test_query_expression_parity():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "query_expression.yml"
    pipeline = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %admins%"))]
    )
    document = RSigmaBackend(processing_pipeline=pipeline).convert(
        SigmaCollection.from_yaml(fixture.read_text())
    )
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(document, handle)
        document_path = handle.name
    rsigma_pipeline = fixtures_dir() / "query_expression_rsigma_pipeline.yml"
    events = [{"User": "alice"}, {"User": "bob"}]
    try:
        yaml_results = _eval(binary, fixture, events, rsigma_pipeline)
        document_results = _eval(binary, document_path, events, rsigma_pipeline)
    finally:
        Path(document_path).unlink(missing_ok=True)
    assert _summary(yaml_results) == _summary(document_results)
    assert len(yaml_results) == 1


@pytest.mark.cli
def test_add_condition_parity():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "whoami.yml"
    pipeline = ProcessingPipeline([ProcessingItem(AddConditionTransformation({"User": "alice"}))])
    document = RSigmaBackend(processing_pipeline=pipeline).convert(
        SigmaCollection.from_yaml(fixture.read_text())
    )
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(document, handle)
        document_path = handle.name
    rsigma_pipeline = fixtures_dir() / "add_condition_rsigma_pipeline.yml"
    events = [
        {"Image": "C:\\Windows\\System32\\whoami.exe", "User": "alice"},
        {"Image": "C:\\Windows\\System32\\whoami.exe", "User": "bob"},
    ]
    try:
        yaml_results = _eval(binary, fixture, events, rsigma_pipeline)
        document_results = _eval(binary, document_path, events)
    finally:
        Path(document_path).unlink(missing_ok=True)
    assert _summary(yaml_results) == _summary(document_results)
    assert len(yaml_results) == 1
