import pytest

pytest.importorskip(
    "rsigma",
    reason='rsigma bindings are not installed; install "pysigma-backend-rsigma[engine]"',
)
