import importlib.metadata
import json
import subprocess
from pathlib import Path

import pytest
from cli_helpers import rsigma_bin, sigma_bin
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaBackendError, SigmaConfigurationError, SigmaConversionError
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


THREE_RULES = (
    TWO_RULES
    + """---
title: Third
logsource: {product: windows}
detection:
    selection: {e: f}
    condition: selection
"""
)


def _rejecting(tmp_path, titles):
    """Fake binary that converts the IR document but rejects the rules with the given titles."""
    return _fake(
        tmp_path,
        f"""import json, sys
if "--version" in sys.argv:
    print("rsigma {VERSION}")
    sys.exit(0)
with open(sys.argv[3]) as handle:
    document = json.load(handle)
titles = [rule["metadata"]["title"] for rule in document["rules"]]
rejected = [title for title in titles if title in {sorted(titles)!r}]
if rejected:
    for title in rejected:
        print(f"Error: rule '{{title}}' failed: backend does not support it", file=sys.stderr)
    sys.exit(2)
print(json.dumps({{"queries": [{{"rule_title": title, "query": title}} for title in titles]}}))
""",
    )


def test_collect_errors_skips_rejected_rules(tmp_path):
    binary = _rejecting(tmp_path, ["Second", "Third"])
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, collect_errors=True)
    queries = backend.convert(SigmaCollection.from_yaml(THREE_RULES))
    assert queries == ["First"]
    assert [(rule.title, type(error)) for rule, error in backend.errors] == [
        ("Second", SigmaConversionError),
        ("Third", SigmaConversionError),
    ]
    assert "backend does not support it" in str(backend.errors[0][1])


def test_collect_errors_all_rules_rejected(tmp_path):
    binary = _rejecting(tmp_path, ["First", "Second"])
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, collect_errors=True)
    assert backend.convert(SigmaCollection.from_yaml(TWO_RULES)) == []
    assert [rule.title for rule, _ in backend.errors] == ["First", "Second"]


def test_without_collect_errors_rejected_rule_fails_conversion(tmp_path):
    binary = _rejecting(tmp_path, ["Second"])
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary)
    with pytest.raises(SigmaConversionError, match="backend does not support it") as error:
        backend.convert(SigmaCollection.from_yaml(THREE_RULES))
    assert error.value.rule.title == "Second"


def test_collect_errors_unknown_rule_is_a_backend_error(tmp_path):
    binary = _failing(tmp_path, "Error: rule 'Unknown' failed: backend does not support it")
    backend = RSigmaPostgresBackend(prefer_cli=True, rsigma_bin=binary, collect_errors=True)
    with pytest.raises(SigmaBackendError, match="Unknown"):
        backend.convert(SigmaCollection.from_yaml(TWO_RULES))


KEYWORD_RULES = """title: Keywords
logsource: {product: windows}
detection:
    keywords:
        '|re': 'ev.l'
    condition: keywords
---
title: Field
logsource: {product: windows}
detection:
    selection: {Image: evil.exe}
    condition: selection
"""


@pytest.mark.engine
@pytest.mark.parametrize("backend, name", TARGETS)
def test_bindings_collect_errors_skips_unsupported_rules(backend, name):
    instance = backend(collect_errors=True)
    queries = instance.convert(SigmaCollection.from_yaml(KEYWORD_RULES))
    assert len(queries) == 1
    assert "evil.exe" in queries[0]
    assert [rule.title for rule, _ in instance.errors] == ["Keywords"]
    assert isinstance(instance.errors[0][1], SigmaConversionError)


@pytest.mark.engine
def test_bindings_without_collect_errors_unsupported_rule_fails_conversion():
    with pytest.raises(SigmaConversionError) as error:
        RSigmaPostgresBackend().convert(SigmaCollection.from_yaml(KEYWORD_RULES))
    assert error.value.rule.title == "Keywords"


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
