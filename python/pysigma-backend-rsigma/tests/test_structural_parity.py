import json
import subprocess

import pytest
from cli_helpers import fixtures_dir, rsigma_bin, sigma_bin
from normalize import normalize

FIXTURES = [
    "whoami",
    "selectors",
    "selector_overlap",
    "array_paths",
    "n_of_selector",
    "regex_flags",
    "fieldref",
    "numeric_and_cidr",
    "neq",
    "keywords",
    "event_count",
    "fieldless_modifiers",
]


def _run(command):
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    assert result.returncode == 0, (command, result.stderr)
    return json.loads(result.stdout)


@pytest.mark.cli
@pytest.mark.parametrize("name", FIXTURES)
def test_structural_parity(name):
    binary = rsigma_bin()
    fixture = fixtures_dir() / f"{name}.yml"
    sigma = _run([sigma_bin(), "convert", "-t", "rsigma", "--without-pipeline", str(fixture)])
    rsigma = _run([binary, "rule", "lower", str(fixture), "--output-format", "ndjson", "--quiet"])
    assert normalize(sigma) == normalize(rsigma)


@pytest.mark.cli
def test_structural_parity_with_pipeline():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "whoami.yml"
    pipeline = fixtures_dir() / "rename_image.yml"
    sigma = _run(
        [
            sigma_bin(),
            "convert",
            "-t",
            "rsigma",
            "--without-pipeline",
            "-p",
            str(pipeline),
            str(fixture),
        ]
    )
    rsigma = _run(
        [
            binary,
            "rule",
            "lower",
            str(fixture),
            "-p",
            str(pipeline),
            "--output-format",
            "ndjson",
            "--quiet",
        ]
    )
    assert normalize(sigma) == normalize(rsigma)
