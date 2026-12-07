import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml
from cli_helpers import rsigma_bin, sigma_bin
from sigma.collection import SigmaCollection

from sigma.backends.rsigma import RSigmaBackend

EXPECTED_FAILURES = Path(__file__).resolve().parent / "corpus_expected_failures.txt"
_WARNING = re.compile(r"^  - (?P<path>.+?\.json): (?P<message>.*)$")


def _expected_failures() -> dict[str, str]:
    expected = {}
    for line in EXPECTED_FAILURES.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rule_id, _, reason = line.partition(" ")
        assert reason, f"{EXPECTED_FAILURES.name}: '{line}' has no reason"
        expected[rule_id] = reason
    return expected


def _rule_id(path: Path) -> str:
    for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        if isinstance(document, dict) and document.get("id"):
            return str(document["id"])
    return path.stem


def _rsigma_rejections(binary: str, directory: Path) -> dict[str, str]:
    def evaluate(rules: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [binary, "engine", "eval", "--rules", str(rules), "--quiet"],
            check=False,
            input="",
            capture_output=True,
            text=True,
        )

    result = evaluate(directory)
    rejected = {}
    for line in result.stderr.splitlines():
        match = _WARNING.match(line)
        if match:
            rejected[Path(match["path"]).stem] = match["message"]
    if result.returncode != 0:
        for path in sorted(directory.glob("*.json")):
            single = evaluate(path)
            if single.returncode != 0:
                rejected[path.stem] = single.stderr.strip().splitlines()[-1]
    return rejected


@pytest.mark.corpus
@pytest.mark.cli
def test_corpus_loads():
    corpus = os.environ.get("SIGMA_CORPUS")
    if not corpus:
        pytest.skip("SIGMA_CORPUS is not set")
    binary = rsigma_bin()
    expected = _expected_failures()
    failures: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as temp:
        staged = Path(temp) / "rules"
        output = Path(temp) / "out"
        staged.mkdir()
        stems: dict[str, str] = {}
        for path in sorted(Path(corpus).rglob("*.yml")):
            rule_id = _rule_id(path)
            collection = SigmaCollection.from_yaml(
                path.read_text(encoding="utf-8"), collect_errors=True
            )
            if collection.errors:
                failures[rule_id] = f"pySigma: {collection.errors[0]}"
                continue
            backend = RSigmaBackend(collect_errors=True)
            backend.convert(collection)
            if backend.errors:
                failures[rule_id] = f"backend: {backend.errors[0][1]}"
                continue
            assert path.stem not in stems, f"duplicate file name {path.stem}"
            stems[path.stem] = rule_id
            shutil.copy(path, staged / path.name)
        result = subprocess.run(
            [
                sigma_bin(),
                "convert",
                "-t",
                "rsigma",
                "--without-pipeline",
                "--output-dir",
                str(output),
                "--output-filename-template",
                "{stem}.json",
                str(staged),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert sorted(path.stem for path in output.glob("*.json")) == sorted(stems)
        for stem, message in _rsigma_rejections(binary, output).items():
            failures[stems[stem]] = f"rsigma: {message}"
    unexpected = {
        rule_id: reason for rule_id, reason in failures.items() if rule_id not in expected
    }
    fixed = sorted(rule_id for rule_id in expected if rule_id not in failures)
    assert not unexpected, f"rules that fail but are not in {EXPECTED_FAILURES.name}: {unexpected}"
    assert not fixed, f"rules listed in {EXPECTED_FAILURES.name} that now succeed: {fixed}"
