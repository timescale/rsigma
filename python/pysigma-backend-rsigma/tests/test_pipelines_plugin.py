import importlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cli_helpers import rsigma_bin, sigma_bin
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

import sigma.pipelines
from sigma.backends.rsigma import RSigmaBackend
from sigma.pipelines.rsigma import (
    rsigma_ecs_linux_pipeline,
    rsigma_ecs_windows_pipeline,
    rsigma_fibratus_windows_pipeline,
    rsigma_sysmon_pipeline,
)

FACTORIES = [
    rsigma_ecs_linux_pipeline,
    rsigma_ecs_windows_pipeline,
    rsigma_fibratus_windows_pipeline,
    rsigma_sysmon_pipeline,
]

RULE = """title: T
logsource: {product: windows, category: process_creation}
detection:
    selection:
        Image|endswith: '\\whoami.exe'
    condition: selection
"""


@pytest.mark.parametrize("factory", FACTORIES)
def test_factories_return_pipelines(factory):
    pipeline = factory()
    assert isinstance(pipeline, ProcessingPipeline)


@pytest.mark.cli
@pytest.mark.parametrize("factory", FACTORIES)
def test_field_names_match_rule_lower(factory):
    binary = rsigma_bin()
    pipeline = factory()
    document = RSigmaBackend(processing_pipeline=pipeline).convert(SigmaCollection.from_yaml(RULE))
    backend_fields = sorted(
        item["field"] for item in document["rules"][0]["detections"]["selection"]["AllOf"]
    )
    yaml_text = None
    try:
        import rsigma

        name = {
            rsigma_ecs_linux_pipeline: "ecs_linux",
            rsigma_ecs_windows_pipeline: "ecs_windows",
            rsigma_fibratus_windows_pipeline: "fibratus_windows",
            rsigma_sysmon_pipeline: "sysmon",
        }[factory]
        yaml_text = rsigma.builtin_pipeline_yaml(name)
    except ImportError:
        pytest.skip("rsigma bindings are not installed")
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as handle:
        handle.write(yaml_text)
        path = handle.name
    try:
        import subprocess

        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as handle:
            handle.write(RULE)
            rule_path = handle.name
        try:
            result = subprocess.run(
                [
                    binary,
                    "rule",
                    "lower",
                    rule_path,
                    "-p",
                    path,
                    "--output-format",
                    "ndjson",
                    "--quiet",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        finally:
            Path(rule_path).unlink(missing_ok=True)
        assert result.returncode == 0, result.stderr
        lowered = json.loads(result.stdout)
        rsigma_fields = sorted(
            item["field"] for item in lowered["rules"][0]["detections"]["selection"]["AllOf"]
        )
    finally:
        Path(path).unlink(missing_ok=True)
    assert backend_fields == rsigma_fields


BLOCK_RSIGMA = """import sys


class _Block:
    def find_spec(self, name, path=None, target=None):
        if name == "rsigma" or name.startswith("rsigma."):
            raise ModuleNotFoundError("No module named 'rsigma'", name="rsigma")
        return None


sys.meta_path.insert(0, _Block())
"""


def test_missing_extra_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "rsigma", None)
    monkeypatch.delitem(sys.modules, "sigma.pipelines.rsigma", raising=False)
    monkeypatch.delattr(sigma.pipelines, "rsigma", raising=False)
    module = importlib.import_module("sigma.pipelines.rsigma")
    assert module.__all__ == []
    for name in (
        "rsigma_ecs_linux_pipeline",
        "rsigma_ecs_windows_pipeline",
        "rsigma_fibratus_windows_pipeline",
        "rsigma_sysmon_pipeline",
    ):
        with pytest.raises(ImportError, match="pysigma-backend-rsigma\\[engine\\]"):
            getattr(module, name)
    with pytest.raises(ImportError, match="pysigma-backend-rsigma\\[engine\\]"):
        from sigma.pipelines.rsigma import rsigma_sysmon_pipeline  # noqa: F401
    with pytest.raises(AttributeError):
        module.unknown_name  # noqa: B018


def _list_pipelines(env):
    result = subprocess.run(
        [sigma_bin(), "list", "pipelines"], check=False, capture_output=True, text=True, env=env
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_sigma_list_pipelines_without_the_engine_extra(tmp_path):
    (tmp_path / "sitecustomize.py").write_text(BLOCK_RSIGMA)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(tmp_path), env.get("PYTHONPATH")]))
    assert "rsigma_sysmon" not in _list_pipelines(env)


def test_sigma_list_pipelines_with_the_engine_extra():
    output = _list_pipelines(dict(os.environ))
    for name in (
        "rsigma_ecs_linux",
        "rsigma_ecs_windows",
        "rsigma_fibratus_windows",
        "rsigma_sysmon",
    ):
        assert name in output
