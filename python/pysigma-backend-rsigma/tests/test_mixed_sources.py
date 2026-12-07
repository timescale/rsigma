import json
import subprocess
import tempfile
from pathlib import Path

import pytest
from cli_helpers import fixtures_dir, repo_root, rsigma_bin, sigma_bin


@pytest.mark.cli
def test_mixed_sources():
    binary = rsigma_bin()
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory)
        converted = subprocess.run(
            [
                sigma_bin(),
                "convert",
                "-t",
                "rsigma",
                "--without-pipeline",
                "-o",
                str(out / "whoami.json"),
                str(fixtures_dir() / "whoami.yml"),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert converted.returncode == 0, converted.stderr
        lowered = subprocess.run(
            [
                binary,
                "rule",
                "lower",
                str(
                    repo_root()
                    / "crates"
                    / "rsigma-cli"
                    / "tests"
                    / "fixtures"
                    / "rule_lower"
                    / "array_scope.yml"
                ),
                "--output-format",
                "ndjson",
                "--quiet",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert lowered.returncode == 0, lowered.stderr
        (out / "array_scope.json").write_text(lowered.stdout)
        evaluation = subprocess.run(
            [
                binary,
                "engine",
                "eval",
                "--rules",
                directory,
                "--output-format",
                "ndjson",
                "--quiet",
                "--emit-detections",
            ],
            check=False,
            input=json.dumps(
                {
                    "Image": "C:\\Windows\\System32\\whoami.exe",
                    "connections": [{"ip": "10.1.2.3"}],
                }
            )
            + "\n",
            capture_output=True,
            text=True,
        )
        assert evaluation.returncode == 0, evaluation.stderr
        titles = {
            json.loads(line)["rule_title"]
            for line in evaluation.stdout.splitlines()
            if line.strip()
        }
        assert titles == {"Whoami", "Array scope"}
