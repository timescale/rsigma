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

FACTORIES = {
    "rsigma_ecs_linux_pipeline": "ecs_linux",
    "rsigma_ecs_windows_pipeline": "ecs_windows",
    "rsigma_fibratus_windows_pipeline": "fibratus_windows",
    "rsigma_sysmon_pipeline": "sysmon",
}

RULE = """title: T
logsource: {product: windows, category: process_creation}
detection:
    selection:
        Image|endswith: '\\whoami.exe'
    condition: selection
"""

BLOCK_RSIGMA = """import sys


class _Block:
    def find_spec(self, name, path=None, target=None):
        if name == "rsigma" or name.startswith("rsigma."):
            raise ModuleNotFoundError("No module named 'rsigma'", name="rsigma")
        return None


sys.meta_path.insert(0, _Block())
"""


def _factory(name):
    import sigma.pipelines.rsigma as module

    return getattr(module, name)


@pytest.mark.engine
@pytest.mark.parametrize("name", sorted(FACTORIES))
def test_factories_return_pipelines(name):
    assert isinstance(_factory(name)(), ProcessingPipeline)


@pytest.mark.engine
@pytest.mark.cli
@pytest.mark.parametrize("name", sorted(FACTORIES))
def test_field_names_match_rule_lower(name):
    import rsigma

    binary = rsigma_bin()
    pipeline = _factory(name)()
    document = RSigmaBackend(processing_pipeline=pipeline).convert(SigmaCollection.from_yaml(RULE))
    backend_fields = sorted(
        item["field"] for item in document["rules"][0]["detections"]["selection"]["AllOf"]
    )
    with tempfile.TemporaryDirectory() as directory:
        pipeline_path = Path(directory) / "pipeline.yml"
        pipeline_path.write_text(rsigma.builtin_pipeline_yaml(FACTORIES[name]))
        rule_path = Path(directory) / "rule.yml"
        rule_path.write_text(RULE)
        result = subprocess.run(
            [
                binary,
                "rule",
                "lower",
                str(rule_path),
                "-p",
                str(pipeline_path),
                "--output-format",
                "ndjson",
                "--quiet",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    assert result.returncode == 0, result.stderr
    lowered = json.loads(result.stdout)
    rsigma_fields = sorted(
        item["field"] for item in lowered["rules"][0]["detections"]["selection"]["AllOf"]
    )
    assert backend_fields == rsigma_fields


def test_missing_extra_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "rsigma", None)
    monkeypatch.delitem(sys.modules, "sigma.pipelines.rsigma", raising=False)
    monkeypatch.delattr(sigma.pipelines, "rsigma", raising=False)
    module = importlib.import_module("sigma.pipelines.rsigma")
    assert module.__all__ == []
    for name in FACTORIES:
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


@pytest.mark.engine
def test_sigma_list_pipelines_with_the_engine_extra():
    output = _list_pipelines(dict(os.environ))
    for name in FACTORIES:
        assert name.removesuffix("_pipeline") in output
