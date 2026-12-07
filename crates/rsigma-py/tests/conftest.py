import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def rsigma_bin():
    binary = os.environ.get("RSIGMA_BIN")
    if not binary:
        if os.environ.get("CI"):
            pytest.fail("RSIGMA_BIN is not set")
        pytest.skip("RSIGMA_BIN is not set")
    return Path(binary)


@pytest.fixture(scope="session")
def fixtures():
    return Path(__file__).resolve().parent / "fixtures"
