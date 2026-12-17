import importlib.metadata
import json
import subprocess
from pathlib import Path

import pytest
from cli_helpers import rsigma_bin, sigma_bin
from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaBackendError,
    SigmaConfigurationError,
    SigmaConversionError,
    SigmaFeatureNotSupportedByBackendError,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import SetStateTransformation

from sigma.backends.rsigma import (
    RSigmaFibratusBackend,
    RSigmaLynxDBBackend,
    RSigmaPostgresBackend,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "native" / "whoami.yml"
GOLDEN = Path(__file__).resolve().parent / "golden" / "native"

TARGETS = [
    (RSigmaPostgresBackend, "postgres"),
    (RSigmaLynxDBBackend, "lynxdb"),
    (RSigmaFibratusBackend, "fibratus"),
]


@pytest.mark.engine
@pytest.mark.parametrize("backend, name", TARGETS)
def test_bindings_path_matches_golden(backend, name):
    document = backend().convert(SigmaCollection.from_yaml(FIXTURE.read_text()))
    assert "\n".join(document).strip() == (GOLDEN / f"{name}.txt").read_text().strip()


@pytest.mark.cli
@pytest.mark.parametrize("backend, name", TARGETS)
def test_cli_path_matches_golden(backend, name):
    binary = rsigma_bin()
    document = backend(prefer_cli=True, rsigma_bin=binary).convert(
        SigmaCollection.from_yaml(FIXTURE.read_text())
    )
    assert "\n".join(document).strip() == (GOLDEN / f"{name}.txt").read_text().strip()


@pytest.mark.engine
@pytest.mark.cli
@pytest.mark.parametrize("backend, name", TARGETS)
def test_bindings_and_cli_paths_agree(backend, name):
    binary = rsigma_bin()
    collection = SigmaCollection.from_yaml(FIXTURE.read_text())
    bindings = backend().convert(collection)
    cli = backend(prefer_cli=True, rsigma_bin=binary).convert(collection)
    assert bindings == cli


@pytest.mark.engine
@pytest.mark.parametrize("prefer_cli", [False, True])
def test_set_state_reaches_postgres_table(prefer_cli):
    pipeline = ProcessingPipeline([ProcessingItem(SetStateTransformation("table", "proc"))])
    options = {"prefer_cli": prefer_cli}
    if prefer_cli:
        options["rsigma_bin"] = rsigma_bin()
    backend = RSigmaPostgresBackend(processing_pipeline=pipeline, **options)
    queries = backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))
    assert queries
    assert "FROM proc" in queries[0]


def test_missing_binary():
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin="/nonexistent/rsigma")
    with pytest.raises(SigmaConfigurationError, match="rsigma"):
        backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


def _fake(tmp_path, body):
    path = tmp_path / "fake_rsigma"
    path.write_text("#!/usr/bin/env python3\n" + body)
    path.chmod(0o755)
    return str(path)


def test_version_mismatch(tmp_path):
    binary = _fake(
        tmp_path,
        """import json, sys
if "--version" in sys.argv:
    print("rsigma 0.0.0")
else:
    print(json.dumps({"queries": []}))
""",
    )
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary)
    with pytest.raises(SigmaConfigurationError, match="0.0.0"):
        backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


VERSION = importlib.metadata.version("pysigma-backend-rsigma")

TWO_RULES = """title: First
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Second
logsource: {product: windows}
detection:
    selection: {c: d}
    condition: selection
"""


def _failing(tmp_path, message):
    return _fake(
        tmp_path,
        f"""import sys
if "--version" in sys.argv:
    print("rsigma {VERSION}")
else:
    print({message!r}, file=sys.stderr)
    sys.exit(2)
""",
    )


def test_exit_code_two_names_the_failing_rule(tmp_path):
    binary = _failing(tmp_path, "Error: rule 'Second' failed: backend does not support it")
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary)
    with pytest.raises(SigmaConversionError, match="backend does not support it") as error:
        backend.convert(SigmaCollection.from_yaml(TWO_RULES))
    assert error.value.rule.title == "Second"


def test_exit_code_two_without_a_rule_is_a_backend_error(tmp_path):
    binary = _failing(tmp_path, "conversion failed")
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary)
    with pytest.raises(SigmaBackendError, match="conversion failed") as error:
        backend.convert(SigmaCollection.from_yaml(TWO_RULES))
    assert not isinstance(error.value, SigmaConversionError)


def _rejecting(tmp_path, rejected):
    """A binary that fails every rule titled in ``rejected`` and converts the rest."""
    return _fake(
        tmp_path,
        f"""import json, sys
if "--version" in sys.argv:
    print("rsigma {VERSION}")
    sys.exit(0)
rejected = {rejected!r}
with open(sys.argv[3]) as handle:
    titles = [rule["metadata"]["title"] for rule in json.load(handle)["rules"]]
failed = [title for title in titles if title in rejected]
for title in failed:
    print(f"Error: rule '{{title}}' failed: {{rejected[title]}}", file=sys.stderr)
if failed:
    sys.exit(2)
queries = [{{"rule_title": title, "rule_id": None, "query": title}} for title in titles]
print(json.dumps({{"queries": queries}}))
""",
    )


def test_collect_errors_skips_the_rules_the_binary_rejects(tmp_path):
    binary = _rejecting(tmp_path, {"Second": "backend does not support keyword/unbound detection"})
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, collect_errors=True)
    assert backend.convert(SigmaCollection.from_yaml(TWO_RULES)) == ["First"]
    [(rule, error)] = backend.errors
    assert rule.title == "Second"
    assert isinstance(error, SigmaFeatureNotSupportedByBackendError)
    assert error.args[0] == "backend does not support keyword/unbound detection"


def test_collect_errors_reports_other_failures_as_conversion_errors(tmp_path):
    binary = _rejecting(
        tmp_path,
        {
            "First": "rule conversion failed: invalid field name",
            "Second": "unresolved placeholder(s) %x% in field 'c'",
        },
    )
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, collect_errors=True)
    assert backend.convert(SigmaCollection.from_yaml(TWO_RULES)) == []
    errors = {rule.title: error for rule, error in backend.errors}
    assert set(errors) == {"First", "Second"}
    assert all(type(error) is SigmaConversionError for error in errors.values())
    assert errors["First"].rule.title == "First"
    assert errors["Second"].args[0] == "unresolved placeholder(s) %x% in field 'c'"


def test_collect_errors_raises_an_error_that_names_no_rule(tmp_path):
    binary = _failing(tmp_path, "conversion failed")
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, collect_errors=True)
    with pytest.raises(SigmaBackendError, match="conversion failed"):
        backend.convert(SigmaCollection.from_yaml(TWO_RULES))
    assert backend.errors == []


KEYWORD_RULES = """title: Keyword
logsource: {product: windows}
detection:
    keywords:
        '|re': 'mimi.*katz'
    condition: keywords
---
title: Field
logsource: {product: windows}
detection:
    selection: {CommandLine: whoami}
    condition: selection
"""


@pytest.mark.engine
@pytest.mark.parametrize("backend, name", TARGETS)
def test_collect_errors_skips_the_rules_the_bindings_reject(backend, name):
    # A keyword regular expression is unsupported by every native backend.
    converter = backend(collect_errors=True)
    queries = converter.convert(SigmaCollection.from_yaml(KEYWORD_RULES))
    assert len(queries) == 1
    assert "whoami" in queries[0]
    [(rule, error)] = converter.errors
    assert rule.title == "Keyword"
    assert isinstance(error, SigmaFeatureNotSupportedByBackendError)
    assert "keyword/unbound detection" in str(error)


@pytest.mark.engine
def test_rejected_rules_raise_without_collect_errors():
    with pytest.raises(SigmaConversionError, match="keyword/unbound detection") as error:
        RSigmaPostgresBackend().convert(SigmaCollection.from_yaml(KEYWORD_RULES))
    assert error.value.rule.title == "Keyword"


@pytest.mark.engine
def test_collect_errors_tells_apart_rules_with_the_same_title():
    backend = RSigmaPostgresBackend(collect_errors=True)
    rules = KEYWORD_RULES.replace("title: Field", "title: Keyword")
    queries = backend.convert(SigmaCollection.from_yaml(rules))
    assert len(queries) == 1
    assert "whoami" in queries[0]
    [(rule, _)] = backend.errors
    assert rule.detection.detections.keys() == {"keywords"}


CORRELATION_RULES = """title: Base
name: base
logsource: {product: windows}
detection:
    selection: {CommandLine: whoami}
    condition: selection
---
title: Count
correlation:
    type: event_count
    rules: [base]
    group-by: [User]
    timespan: 5m
    condition: {gte: 3}
"""


@pytest.mark.engine
def test_collect_errors_skips_a_correlation_the_bindings_reject():
    backend = RSigmaLynxDBBackend(collect_errors=True)
    queries = backend.convert(SigmaCollection.from_yaml(CORRELATION_RULES))
    assert len(queries) == 1
    assert "whoami" in queries[0]
    [(rule, error)] = backend.errors
    assert rule.title == "Count"
    assert isinstance(error, SigmaFeatureNotSupportedByBackendError)


def _recording(tmp_path):
    log = tmp_path / "calls.log"
    binary = _fake(
        tmp_path,
        f"""import json, sys
with open({str(log)!r}, "a") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
if "--version" in sys.argv:
    print("rsigma {VERSION}")
else:
    print(json.dumps({{"queries": []}}))
""",
    )
    return binary, log


def _calls(log):
    return [json.loads(line) for line in log.read_text().splitlines()]


def test_binary_version_is_read_once_per_instance(tmp_path):
    binary, log = _recording(tmp_path)
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary)
    backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))
    backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))
    assert [call for call in _calls(log) if call == ["--version"]] == [["--version"]]


def test_option_values_from_sigma_cli_are_strings(tmp_path):
    binary, log = _recording(tmp_path)
    backend = RSigmaPostgresBackend(
        prefer_cli="true", rsigma_bin=binary, table="events", limit=5, strict=True
    )
    backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))
    [command] = [call for call in _calls(log) if call != ["--version"]]
    options = [command[index + 1] for index, arg in enumerate(command) if arg == "-O"]
    assert options == ["table=events", "limit=5", "strict=true"]


def test_repeated_option_is_rejected(tmp_path):
    binary, _ = _recording(tmp_path)
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, table=["a", "b"])
    with pytest.raises(SigmaConfigurationError, match="backend option 'table' takes a single"):
        backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


def test_prefer_cli_string_true_uses_the_binary():
    backend = RSigmaPostgresBackend(prefer_cli="true", rsigma_bin="/nonexistent/rsigma")
    with pytest.raises(SigmaConfigurationError, match="no rsigma binary found"):
        backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


@pytest.mark.engine
def test_prefer_cli_string_false_uses_the_bindings():
    backend = RSigmaPostgresBackend(prefer_cli="false", rsigma_bin="/nonexistent/rsigma")
    assert backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


def test_prefer_cli_rejects_other_values():
    backend = RSigmaPostgresBackend(prefer_cli="maybe")
    with pytest.raises(SigmaConfigurationError, match="'prefer_cli' must be true or false"):
        backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


def test_timeout(tmp_path, monkeypatch):
    binary = _fake(
        tmp_path,
        f"""import json, sys
if "--version" in sys.argv:
    print("rsigma {VERSION}")
else:
    print(json.dumps({{"queries": []}}))
""",
    )
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary)

    def fake_run(command, **kwargs):
        if command[0] == binary and command[1] == "--version":
            return subprocess.CompletedProcess(command, 0, stdout=f"rsigma {VERSION}\n", stderr="")
        raise subprocess.TimeoutExpired(command, 300)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(SigmaBackendError, match="timed out"):
        backend.convert(SigmaCollection.from_yaml(FIXTURE.read_text()))


@pytest.mark.cli
def test_sigma_cli_convert_rsigma_postgres():
    rsigma_bin()
    result = subprocess.run(
        [
            sigma_bin(),
            "convert",
            "-t",
            "rsigma_postgres",
            "--without-pipeline",
            str(FIXTURE),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "SELECT * FROM security_events" in result.stdout
