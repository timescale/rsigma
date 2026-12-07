import json
import subprocess
import tempfile
from pathlib import Path

import pytest
from cli_helpers import fixtures_dir, rsigma_bin
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import SetStateTransformation

from sigma.backends.rsigma import RSigmaBackend


@pytest.mark.cli
def test_state_forwarding():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "whoami.yml"
    pipeline = ProcessingPipeline([ProcessingItem(SetStateTransformation("table", "proc"))])
    document = RSigmaBackend(processing_pipeline=pipeline).convert(
        SigmaCollection.from_yaml(fixture.read_text())
    )
    assert document["rules"][0]["metadata"]["custom_attributes"]["rsigma.pipeline_state"] == {
        "table": "proc"
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(document, handle)
        document_path = handle.name
    try:
        from_document = subprocess.run(
            [
                binary,
                "backend",
                "convert",
                "-t",
                "postgres",
                "--without-pipeline",
                document_path,
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        from_yaml = subprocess.run(
            [
                binary,
                "backend",
                "convert",
                "-t",
                "postgres",
                str(fixture),
                "-p",
                str(fixtures_dir() / "state_rsigma_pipeline.yml"),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    finally:
        Path(document_path).unlink(missing_ok=True)
    assert from_document.returncode == 0, from_document.stderr
    assert from_yaml.returncode == 0, from_yaml.stderr
    assert from_document.stdout.strip() == from_yaml.stdout.strip()
    assert "proc" in from_document.stdout
