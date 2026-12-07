#!/usr/bin/env python3
"""Run pySigma's own matching tests against RSigmaMatcher.

The pySigma checkout is temporary and nothing from it is committed. By default
the installed pySigma version selects the git tag; ``--ref main`` tests against
pySigma's main branch. The checkout's own ``sigma`` package is imported first,
so the tests run against the checked-out pySigma. A root conftest.py swaps
``SigmaMatcher`` for ``RSigmaMatcher`` before test collection, and the tests
listed in ``upstream_deselect.txt`` are deselected.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CONFTEST = """import sigma.matching
import sigma.matching.matcher
from sigma.backends.rsigma.matching import RSigmaMatcher

sigma.matching.SigmaMatcher = RSigmaMatcher
sigma.matching.matcher.SigmaMatcher = RSigmaMatcher
"""


def deselected(path: Path) -> list[str]:
    tests = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            tests.append(line.split(" ", 1)[0])
    return tests


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ref",
        default=f"v{importlib.metadata.version('pysigma')}",
        help="pySigma git tag or branch to test against (default: the installed version's tag)",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary clone")
    args = parser.parse_args()

    package_root = Path(__file__).resolve().parents[2] / "python" / "pysigma-backend-rsigma"
    deselect_file = package_root / "tests" / "conformance" / "upstream_deselect.txt"
    clone = Path(tempfile.mkdtemp(prefix="pysigma-upstream-", dir=os.environ.get("RUNNER_TEMP")))
    try:
        subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                args.ref,
                "https://github.com/SigmaHQ/pySigma.git",
                str(clone),
            ],
            check=True,
        )
        (clone / "conftest.py").write_text(CONFTEST, encoding="utf-8")
        command = [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "tests/test_matching.py",
        ]
        for test in deselected(deselect_file):
            command.extend(["--deselect", test])
        return subprocess.run(command, cwd=clone, check=False).returncode
    finally:
        if args.keep:
            print(f"kept the pySigma checkout at {clone}")
        else:
            shutil.rmtree(clone, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
