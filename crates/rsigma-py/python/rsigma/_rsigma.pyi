import os
from typing import Any, Self, final

__all__ = [
    "ConversionResult",
    "ConvertError",
    "CorrelationEngine",
    "DaemonError",
    "Engine",
    "EvalError",
    "FixResult",
    "LowerResult",
    "ParseError",
    "ParseResult",
    "PipelineError",
    "RSigmaError",
    "StateError",
    "_DaemonCore",
    "__features__",
    "__version__",
    "_to_json",
    "backends",
    "builtin_pipeline_yaml",
    "builtin_pipelines",
    "convert",
    "convert_ir",
    "fix",
    "fmt",
    "lint",
    "lint_directory",
    "lint_file",
    "lint_rules",
    "lower",
    "parse",
    "parse_directory",
    "parse_file",
]

__version__: str
__features__: frozenset[str]

class RSigmaError(Exception): ...

class ParseError(RSigmaError):
    diagnostics: list[dict[str, Any]]

class PipelineError(RSigmaError): ...
class EvalError(RSigmaError): ...
class StateError(RSigmaError): ...
class ConvertError(RSigmaError): ...

class DaemonError(RSigmaError):
    code: int

@final
class CorrelationEngine:
    def __new__(
        cls,
        config: dict[str, Any] | None = None,
        logsource_fields: dict[str, str] | None = None,
        logsource_defaults: dict[str, str | None] | None = None,
        logsource_mode: str = "conflict",
        workers: int | None = None,
        **config_overrides: Any,
    ) -> Self: ...
    def add_yaml(self, text: str) -> None: ...
    def add_file(self, path: str | os.PathLike[str]) -> None: ...
    def add_directory(self, path: str | os.PathLike[str]) -> None: ...
    def add_ir(self, document: str | bytes) -> None: ...
    def add_pipeline(self, yaml: str) -> None: ...
    def add_builtin_pipeline(self, name: str) -> None: ...
    def process(
        self, event: Any, logsource: Any = None, event_id: str | None = None
    ) -> list[dict[str, Any]]: ...
    def process_at(
        self,
        event: Any,
        timestamp: Any,
        logsource: Any = None,
        event_id: str | None = None,
    ) -> list[dict[str, Any]]: ...
    def process_batch(
        self,
        events: list[Any],
        timestamps: Any = None,
        logsources: Any = None,
        event_ids: Any = None,
    ) -> list[list[dict[str, Any]]]: ...
    def process_ndjson(self, data: bytes | str) -> list[list[dict[str, Any]]]: ...
    def process_stream(
        self,
        events: Any,
        on_results: Any,
        *,
        batch_size: int = 1000,
        timestamps: Any = None,
        logsources: Any = None,
        event_ids: Any = None,
    ) -> int: ...
    def advance_clock(self, timestamp: Any) -> list[dict[str, Any]]: ...
    def finalize(self) -> list[dict[str, Any]]: ...
    def rules(self) -> list[dict[str, Any]]: ...
    def export_state(self) -> dict[str, Any]: ...
    def import_state(self, state: dict[str, Any]) -> None: ...

@final
class Engine:
    def __new__(
        cls,
        pipelines: list[str] | None = None,
        logsource_fields: dict[str, str] | None = None,
        logsource_defaults: dict[str, str | None] | None = None,
        logsource_mode: str = "conflict",
        match_detail: str | None = None,
        include_event: bool = False,
        workers: int | None = None,
    ) -> Self: ...
    def add_yaml(self, text: str) -> None: ...
    def add_file(self, path: str | os.PathLike[str]) -> None: ...
    def add_directory(self, path: str | os.PathLike[str]) -> None: ...
    def add_ir(self, document: str | bytes) -> None: ...
    def add_pipeline(self, yaml: str) -> None: ...
    def add_builtin_pipeline(self, name: str) -> None: ...
    def rule_count(self) -> int: ...
    def rules(self) -> list[dict[str, Any]]: ...
    def evaluate(self, event: Any, logsource: Any = None) -> list[dict[str, Any]]: ...
    def evaluate_batch(
        self, events: list[Any], logsources: list[Any] | None = None
    ) -> list[list[dict[str, Any]]]: ...
    def evaluate_ndjson(self, data: bytes | str) -> list[list[dict[str, Any]]]: ...
    def evaluate_stream(
        self,
        events: Any,
        on_results: Any,
        *,
        batch_size: int = 1000,
        logsources: Any = None,
    ) -> int: ...
    def explain(self, rule: int | str, event: Any) -> dict[str, Any]: ...

@final
class ParseResult:
    collection: dict[str, Any]
    diagnostics: list[dict[str, Any]]

@final
class FixResult:
    text: str
    applied: int
    failed: int

@final
class ConversionResult:
    queries: list[dict[str, Any]]
    warnings: list[str]

@final
class LowerResult:
    document: str
    skipped: list[dict[str, Any]]

def parse(text: str, strict: bool = True) -> ParseResult: ...
def parse_file(path: str | os.PathLike[str], strict: bool = True) -> ParseResult: ...
def parse_directory(
    path: str | os.PathLike[str], strict: bool = True
) -> ParseResult: ...
def lint(
    text: str, config: str | os.PathLike[str] | None = None
) -> list[dict[str, Any]]: ...
def lint_file(
    path: str | os.PathLike[str], config: str | os.PathLike[str] | None = None
) -> list[dict[str, Any]]: ...
def lint_directory(
    path: str | os.PathLike[str], config: str | os.PathLike[str] | None = None
) -> list[dict[str, Any]]: ...
def lint_rules() -> list[dict[str, Any]]: ...
def fmt(text: str) -> str: ...
def fix(text: str, config: str | os.PathLike[str] | None = None) -> FixResult: ...
def lower(
    text: str,
    pipelines: list[str] | None = None,
    skip_unsupported: bool = False,
) -> LowerResult: ...
def backends() -> list[str]: ...
def convert(
    text: str,
    target: str,
    pipelines: list[str] | None = None,
    output_format: str | None = None,
    options: dict[str, str] | None = None,
) -> ConversionResult: ...
def convert_ir(
    document: str | bytes,
    target: str,
    pipelines: list[str] | None = None,
    output_format: str | None = None,
    options: dict[str, str] | None = None,
) -> ConversionResult: ...
def builtin_pipelines() -> list[str]: ...
def builtin_pipeline_yaml(name: str) -> str: ...
def _to_json(value: Any) -> Any: ...

@final
class _DaemonCore:
    def __init__(self) -> None: ...
    def start(
        self, args: list[str], input_capacity: int, output_capacity: int
    ) -> None: ...
    def push(self, data: str | bytes, event_id: str | None = None) -> None: ...
    def push_many(self, events: list[str | bytes]) -> None: ...
    def recv(self, timeout_secs: float | None = None) -> list[bytes]: ...
    def reload(self) -> None: ...
    def stop(
        self, timeout_secs: float
    ) -> tuple[list[bytes], int | None, str | None]: ...
    def api_addr(self) -> str | None: ...
    def running(self) -> bool: ...
