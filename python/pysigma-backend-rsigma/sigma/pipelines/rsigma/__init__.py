"""rsigma's builtin pipelines as pySigma processing pipelines.

The factories exist only when the rsigma bindings are installed, so pySigma's
plugin discovery and ``sigma list pipelines`` keep working without them.
Importing a factory without the bindings raises an ``ImportError`` naming the
``engine`` extra.
"""

from __future__ import annotations

from typing import Any

import yaml
from sigma.processing.pipeline import ProcessingPipeline

_PIPELINES = {
    "rsigma_ecs_windows_pipeline": "ecs_windows",
    "rsigma_ecs_linux_pipeline": "ecs_linux",
    "rsigma_fibratus_windows_pipeline": "fibratus_windows",
    "rsigma_sysmon_pipeline": "sysmon",
}
_MISSING_EXTRA = (
    "rsigma builtin pipelines require the rsigma bindings; install them with "
    'pip install "pysigma-backend-rsigma[engine]"'
)

try:
    import rsigma
except ImportError:
    __all__: list[str] = []

    def __getattr__(name: str) -> Any:
        if name in _PIPELINES:
            raise ImportError(_MISSING_EXTRA)
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

else:

    def _load(name: str) -> ProcessingPipeline:
        yaml_text = rsigma.builtin_pipeline_yaml(name)
        data = yaml.safe_load(yaml_text)
        for item in data.get("transformations", []):
            item.pop("prepend", None)
            item.pop("field_refs", None)
        return ProcessingPipeline.from_yaml(yaml.safe_dump(data))

    def rsigma_ecs_windows_pipeline() -> ProcessingPipeline:
        return _load(_PIPELINES["rsigma_ecs_windows_pipeline"])

    def rsigma_ecs_linux_pipeline() -> ProcessingPipeline:
        return _load(_PIPELINES["rsigma_ecs_linux_pipeline"])

    def rsigma_fibratus_windows_pipeline() -> ProcessingPipeline:
        return _load(_PIPELINES["rsigma_fibratus_windows_pipeline"])

    def rsigma_sysmon_pipeline() -> ProcessingPipeline:
        return _load(_PIPELINES["rsigma_sysmon_pipeline"])

    __all__ = [
        "rsigma_ecs_linux_pipeline",
        "rsigma_ecs_windows_pipeline",
        "rsigma_fibratus_windows_pipeline",
        "rsigma_sysmon_pipeline",
    ]
