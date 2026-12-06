# The goldens are the CLI's output for the parity fixtures. From crates/rsigma-py/tests:
#
#   rsigma engine eval --rules fixtures/parity/detection.yml --output-format ndjson \
#     < fixtures/parity/events.ndjson > golden/eval/detection.ndjson
#   rsigma engine eval --rules fixtures/parity/correlation.yml --output-format ndjson \
#     < fixtures/parity/correlation_events.ndjson > golden/eval/correlation.ndjson
#
# RSIGMA_UPDATE_GOLDEN=1 with RSIGMA_BIN set rewrites them.
import json
import os
import subprocess
from pathlib import Path

import pytest

import rsigma

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "parity"
GOLDEN = Path(__file__).resolve().parent / "golden" / "eval"


def golden(name, rules, events):
    path = GOLDEN / name
    if os.environ.get("RSIGMA_UPDATE_GOLDEN") == "1":
        binary = os.environ.get("RSIGMA_BIN")
        if not binary:
            pytest.fail("RSIGMA_UPDATE_GOLDEN=1 needs RSIGMA_BIN")
        output = subprocess.run(
            [binary, "engine", "eval", "--rules", str(FIXTURES / rules), "--output-format", "ndjson"],
            input=(FIXTURES / events).read_text(),
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        path.write_text(output)
    return [json.dumps(json.loads(line), sort_keys=True) for line in path.read_text().splitlines() if line]


def sorted_keys(results):
    return [json.dumps(result, sort_keys=True) for result in results]


def events(path):
    return path.read_text()


def test_engine_matches_cli_goldens():
    engine = rsigma.Engine()
    engine.add_file(str(FIXTURES / "detection.yml"))
    actual = [item for batch in engine.evaluate_ndjson(events(FIXTURES / "events.ndjson")) for item in batch]
    assert sorted_keys(actual) == golden("detection.ndjson", "detection.yml", "events.ndjson")


def test_correlation_matches_cli_goldens():
    engine = rsigma.CorrelationEngine(emit_detections=False)
    engine.add_file(str(FIXTURES / "correlation.yml"))
    actual = [
        item
        for batch in engine.process_ndjson(events(FIXTURES / "correlation_events.ndjson"))
        for item in batch
    ]
    assert sorted_keys(actual) == golden("correlation.ndjson", "correlation.yml", "correlation_events.ndjson")


@pytest.mark.cli
@pytest.mark.skipif("daemon" not in rsigma.__features__, reason="needs the daemon feature")
def test_daemon_matches_cli_daemon(rsigma_bin):
    cli = subprocess.run(
        [
            str(rsigma_bin),
            "engine",
            "daemon",
            "--rules",
            str(FIXTURES / "detection.yml"),
            "--input",
            "stdin",
            "--output",
            "stdout",
            "--api-addr",
            "127.0.0.1:0",
        ],
        input=events(FIXTURES / "events.ndjson"),
        text=True,
        capture_output=True,
        timeout=30,
    )
    cli_lines = sorted(line for line in cli.stdout.splitlines() if line.strip())
    with rsigma.Daemon(["--rules", str(FIXTURES / "detection.yml")]) as daemon:
        for line in events(FIXTURES / "events.ndjson").splitlines():
            daemon.push(line)
        deadline = 10
        binding = []
        while len(binding) < 1 and deadline:
            binding.extend(daemon.results(timeout=1))
            deadline -= 1
    binding_lines = sorted(json.dumps(item, separators=(",", ":")) for item in binding)
    assert binding_lines == cli_lines
