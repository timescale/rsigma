from pathlib import Path
from typing import Any


def expectations_path() -> Path:
    return Path(__file__).resolve().parent / "expectations.yaml"


def summary(matches: list[Any]) -> list[str]:
    return sorted(
        f"{match.rule.title}|{len(match.events)}|{match.group_values}" for match in matches
    )
