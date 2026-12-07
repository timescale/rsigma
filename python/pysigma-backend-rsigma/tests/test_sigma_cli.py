import json
import subprocess
import tempfile
from pathlib import Path

import pytest
from cli_helpers import fixtures_dir, rsigma_bin, sigma_bin


def _run(command, **kwargs):
    return subprocess.run(command, check=False, capture_output=True, text=True, **kwargs)


@pytest.mark.cli
def test_sigma_cli_targets():
    result = _run([sigma_bin(), "list", "targets"])
    assert result.returncode == 0, result.stderr
    assert "rsigma" in result.stdout


@pytest.mark.cli
def test_sigma_cli_stdout_and_file():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "whoami.yml"
    stdout = _run([sigma_bin(), "convert", "-t", "rsigma", "--without-pipeline", str(fixture)])
    assert stdout.returncode == 0, stdout.stderr
    document = json.loads(stdout.stdout)
    assert document["format"] == "rsigma-ir"
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "whoami.json"
        result = _run(
            [
                sigma_bin(),
                "convert",
                "-t",
                "rsigma",
                "--without-pipeline",
                "-o",
                str(path),
                str(fixture),
            ]
        )
        assert result.returncode == 0, result.stderr
        loaded = json.loads(path.read_text())
        assert loaded["format"] == "rsigma-ir"
        evaluation = _run(
            [
                binary,
                "engine",
                "eval",
                "--rules",
                str(path),
                "--output-format",
                "ndjson",
                "--quiet",
            ],
            input=json.dumps({"Image": "C:\\Windows\\System32\\whoami.exe"}) + "\n",
        )
        assert evaluation.returncode == 0, evaluation.stderr
        assert "Whoami" in evaluation.stdout


@pytest.mark.cli
def test_sigma_cli_text_format():
    fixture = fixtures_dir() / "whoami.yml"
    result = _run(
        [sigma_bin(), "convert", "-t", "rsigma", "--without-pipeline", "-f", "text", str(fixture)]
    )
    assert result.returncode == 0, result.stderr
    line = result.stdout.strip().splitlines()[-1]
    assert json.loads(line)["format"] == "rsigma-ir"


@pytest.mark.cli
def test_sigma_cli_output_dir():
    binary = rsigma_bin()
    fixture = fixtures_dir() / "event_count.yml"
    with tempfile.TemporaryDirectory() as directory:
        result = _run(
            [
                sigma_bin(),
                "convert",
                "-t",
                "rsigma",
                "--without-pipeline",
                "--output-dir",
                directory,
                "--output-filename-template",
                "{stem}.json",
                str(fixture),
            ]
        )
        assert result.returncode == 0, result.stderr
        files = list(Path(directory).glob("*.json"))
        assert files
        events = (
            "\n".join(
                json.dumps(
                    {
                        "EventID": 4625,
                        "TargetUserName": "alice",
                        "@timestamp": f"2025-01-01T00:00:{index:02d}Z",
                    }
                )
                for index in range(10)
            )
            + "\n"
        )
        for path in files:
            evaluation = _run(
                [
                    binary,
                    "engine",
                    "eval",
                    "--rules",
                    str(path),
                    "--output-format",
                    "ndjson",
                    "--quiet",
                ],
                input=events,
            )
            assert evaluation.returncode == 0, evaluation.stderr
        evaluation = _run(
            [
                binary,
                "engine",
                "eval",
                "--rules",
                directory,
                "--output-format",
                "ndjson",
                "--quiet",
            ],
            input=events,
        )
        assert evaluation.returncode == 0, evaluation.stderr
        lint = _run([binary, "rule", "lint", directory, "--output-format", "json"])
        assert lint.returncode == 0, lint.stderr
        findings = json.loads(lint.stdout)["findings"]
        assert all(finding["rule"] != "ir_document_error" for finding in findings)
