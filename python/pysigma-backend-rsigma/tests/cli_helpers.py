import os
import sys
from pathlib import Path

import pytest


def rsigma_bin() -> str:
    binary = os.environ.get("RSIGMA_BIN")
    if not binary:
        if os.environ.get("CI") == "true":
            pytest.fail("RSIGMA_BIN is not set")
        pytest.skip("RSIGMA_BIN is not set")
    return binary


def sigma_bin() -> str:
    return str(Path(sys.executable).parent / "sigma")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def fixtures_dir() -> Path:
    return Path(__file__).resolve().parent / "fixtures" / "parity"
