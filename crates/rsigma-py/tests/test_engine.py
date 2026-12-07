import json
import os
import subprocess
from pathlib import Path

import pytest

import rsigma

LOWERED = Path(__file__).resolve().parent / "fixtures" / "lowered"

RULE = "title: Whoami\nid: whoami-rule\nname: whoami\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        CommandLine|contains: whoami\n    condition: selection\nlevel: medium\n"
EVENT = {"CommandLine": "cmd /c whoami", "product": "windows", "category": "process_creation"}


def engine():
    e = rsigma.Engine()
    e.add_yaml(RULE)
    return e


def test_detects_whoami():
    matches = engine().evaluate(EVENT)
    assert matches[0]["rule_title"] == "Whoami"


def test_batch_and_ndjson_agree():
    e = engine()
    batch = e.evaluate_batch([EVENT, {"CommandLine": "hostname", "product": "windows"}])
    ndjson = e.evaluate_ndjson(
        json.dumps(EVENT) + "\n\n" + json.dumps({"CommandLine": "hostname", "product": "windows"}) + "\n"
    )
    assert batch == ndjson


def test_ndjson_blank_line_skipped_and_bad_line_named():
    e = engine()
    results = e.evaluate_ndjson("\n" + json.dumps(EVENT) + "\n")
    assert len(results) == 1
    with pytest.raises(rsigma.EvalError) as caught:
        e.evaluate_ndjson("{bad}\n")
    assert "line 1" in str(caught.value)


def test_builtin_pipeline_sysmon():
    e = rsigma.Engine(pipelines=["sysmon"])
    e.add_yaml(
        "title: Sysmon\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection\n"
    )
    matches = e.evaluate({"Image": "C:\\whoami.exe", "EventID": 1, "product": "windows"})
    assert matches


def test_yaml_field_mapping_pipeline():
    e = rsigma.Engine()
    e.add_pipeline(
        "name: map\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      CommandLine: process.command_line\n"
    )
    e.add_yaml(RULE)
    matches = e.evaluate({"process": {"command_line": "whoami"}, "product": "windows"})
    assert matches


def normalized_producer(document):
    value = json.loads(document)
    value["producer"] = "rsigma VERSION"
    return value


def test_add_ir_from_rule_lower():
    # whoami.json is `rsigma rule lower tests/fixtures/lowered/whoami.yml --quiet`.
    document = (LOWERED / "whoami.json").read_text()
    binary = os.environ.get("RSIGMA_BIN")
    if binary:
        lowered = subprocess.run(
            [binary, "rule", "lower", str(LOWERED / "whoami.yml"), "--quiet"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        assert normalized_producer(lowered) == normalized_producer(document)
        document = lowered
    e = rsigma.Engine()
    e.add_ir(document)
    assert e.rules()[0]["id"] == "whoami-rule"
    assert e.evaluate(EVENT)[0]["rule_title"] == "Whoami"
    from_bytes = rsigma.Engine()
    from_bytes.add_ir(document.encode())
    assert from_bytes.evaluate(EVENT) == e.evaluate(EVENT)


def test_add_ir_rejects_wrong_types():
    with pytest.raises(TypeError):
        rsigma.Engine().add_ir(1)
    with pytest.raises(ValueError):
        rsigma.Engine().add_ir(b"\xff")


def test_add_yaml_syntax_error_raises_parse_error(tmp_path):
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.Engine().add_yaml("title: [unterminated")
    assert caught.value.diagnostics[0]["kind"] == "yaml_syntax"
    (tmp_path / "bad.yml").write_text("title: [unterminated")
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.Engine().add_file(tmp_path / "bad.yml")
    assert caught.value.diagnostics
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.Engine().add_directory(tmp_path)
    assert caught.value.diagnostics


def test_add_errors_carry_diagnostics(tmp_path):
    for add in (rsigma.Engine().add_file, rsigma.Engine().add_directory):
        with pytest.raises(rsigma.ParseError) as caught:
            add(tmp_path / "missing")
        assert "missing" in caught.value.diagnostics[0]["message"]
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.Engine().add_ir("{}")
    assert caught.value.diagnostics


def test_add_file_and_directory_accept_paths(tmp_path):
    (tmp_path / "rule.yml").write_text(RULE)
    by_file = rsigma.Engine()
    by_file.add_file(tmp_path / "rule.yml")
    by_directory = rsigma.Engine()
    by_directory.add_directory(tmp_path)
    assert by_file.rule_count() == by_directory.rule_count() == 1


def test_add_file_ir_document(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(rsigma.lower(RULE).document)
    e = rsigma.Engine()
    e.add_file(str(path))
    assert e.evaluate(EVENT)


def test_schema_mismatch_error():
    document = json.loads(rsigma.lower(RULE).document)
    document["ir_schema_version"] = 3
    document = json.dumps(document)
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.Engine().add_ir(document)
    assert "IR schema version 3" in caught.value.diagnostics[0]["message"]


def test_logsource_conflict_and_strict_modes():
    e = engine()
    assert e.evaluate({"CommandLine": "whoami"}, logsource={"product": "linux"}) == []
    assert e.evaluate({"CommandLine": "whoami"}, logsource={"product": "windows"})
    strict = rsigma.Engine(logsource_mode="strict")
    strict.add_yaml(RULE)
    assert strict.evaluate({"CommandLine": "whoami"}) == []
    assert strict.evaluate(
        {"CommandLine": "whoami"},
        logsource={"product": "windows", "category": "process_creation", "service": None},
    )


def test_event_fields_are_logsource_only_with_logsource_fields():
    event = {"CommandLine": "whoami", "product": "linux", "os": "linux"}
    assert engine().evaluate(event)
    literal = rsigma.Engine(logsource_fields={})
    literal.add_yaml(RULE)
    assert literal.evaluate(event) == []
    mapped = rsigma.Engine(logsource_fields={"product": "os"})
    mapped.add_yaml(RULE)
    assert mapped.evaluate({**event, "product": "windows"}) == []
    assert mapped.evaluate({**event, "os": "windows"})


def test_logsource_defaults_apply_without_fields():
    e = rsigma.Engine(logsource_defaults={"product": "linux"})
    e.add_yaml(RULE)
    assert e.evaluate({"CommandLine": "whoami", "product": "windows"}) == []
    assert e.evaluate({"CommandLine": "whoami"}, logsource={"product": "windows"})


def test_logsource_rejects_bad_values():
    e = engine()
    for logsource in ("windows", 1, {"product": 1}, object()):
        with pytest.raises(TypeError):
            e.evaluate(EVENT, logsource=logsource)
    with pytest.raises(ValueError, match="unknown logsource key 'os'"):
        e.evaluate(EVENT, logsource={"os": "linux"})
    with pytest.raises(TypeError):
        rsigma.Engine(logsource_fields=["product"])
    with pytest.raises(TypeError):
        rsigma.Engine(logsource_fields={"product": 1})
    with pytest.raises(TypeError):
        rsigma.Engine(logsource_defaults={"product": 1})


class LogSource:
    category = "process_creation"
    product = "windows"
    service = None


def test_logsource_object_attributes():
    e = engine()
    matches = e.evaluate({"CommandLine": "whoami"}, logsource=LogSource())
    assert matches


def test_explain_by_index_id_and_title():
    e = engine()
    assert e.explain(0, EVENT)["rule_title"] == "Whoami"
    assert e.explain("whoami-rule", EVENT)["rule_title"] == "Whoami"
    assert e.explain("whoami", EVENT)["rule_title"] == "Whoami"
    assert e.explain("Whoami", EVENT)["rule_title"] == "Whoami"


def test_explain_prefers_ids_then_names_then_titles():
    e = rsigma.Engine()
    for title, rule_id, name in [("shared", "a", "b"), ("Second", "shared", "c"), ("Third", "d", "shared")]:
        e.add_yaml(RULE.replace("title: Whoami", f"title: {title}").replace("whoami-rule", rule_id).replace("name: whoami", f"name: {name}"))
    assert e.explain("shared", EVENT)["rule_title"] == "Second"
    assert e.explain("b", EVENT)["rule_title"] == "shared"
    e = rsigma.Engine()
    for title, rule_id, name in [("shared", "a", "b"), ("Third", "d", "shared")]:
        e.add_yaml(RULE.replace("title: Whoami", f"title: {title}").replace("whoami-rule", rule_id).replace("name: whoami", f"name: {name}"))
    assert e.explain("shared", EVENT)["rule_title"] == "Third"


def test_explain_errors():
    e = engine()
    for index in (5, -1, 2**70):
        with pytest.raises(IndexError):
            e.explain(index, EVENT)
    with pytest.raises(KeyError):
        e.explain("nope", EVENT)
    for rule in (1.5, True, None, b"whoami"):
        with pytest.raises(TypeError):
            e.explain(rule, EVENT)


def test_argument_types_and_values():
    e = engine()
    with pytest.raises(TypeError):
        e.evaluate_batch((EVENT,))
    with pytest.raises(TypeError):
        e.evaluate_batch([EVENT], logsources=({"product": "windows"},))
    with pytest.raises(ValueError):
        e.evaluate_batch([EVENT], logsources=[])
    with pytest.raises(TypeError):
        e.evaluate_ndjson(1)
    for size in (0, -1):
        with pytest.raises(ValueError):
            e.evaluate_stream([EVENT], lambda batch: None, batch_size=size)
    for workers in (0, -1):
        with pytest.raises(ValueError):
            rsigma.Engine(workers=workers)
    with pytest.raises(TypeError):
        rsigma.Engine(pipelines="sysmon")


def test_workers():
    e = rsigma.Engine(workers=2)
    e.add_yaml(RULE)
    assert e.evaluate_batch([EVENT])[0]


def test_evaluate_stream_batches():
    e = rsigma.Engine(include_event=True)
    e.add_yaml(RULE)
    events = [{"CommandLine": f"whoami {index}" if index % 3 else "hostname"} for index in range(300)]
    batches = []
    total = e.evaluate_stream(events, lambda batch: batches.append(batch), batch_size=100)
    expected = [result for results in e.evaluate_batch(events) for result in results]
    assert len(batches) <= 3
    assert [result for batch in batches for result in batch] == expected
    assert total == len(expected) == 200


def test_evaluate_ndjson_bytes_and_invalid_utf8():
    e = engine()
    assert e.evaluate_ndjson(json.dumps(EVENT).encode()) == e.evaluate_batch([EVENT])
    with pytest.raises(rsigma.EvalError, match="line 2"):
        e.evaluate_ndjson(json.dumps(EVENT).encode() + b"\n\"\xff\"\n")


def test_evaluate_stream_callback_error_propagates():
    e = engine()

    def fail(_):
        raise ValueError("stop")

    with pytest.raises(ValueError):
        e.evaluate_stream([EVENT] * 10, fail, batch_size=5)


def test_evaluate_stream_consumes_lazily():
    e = engine()
    delivered = []

    def events():
        for index in range(300):
            if index == 150:
                raise RuntimeError("boom")
            yield EVENT

    with pytest.raises(RuntimeError):
        e.evaluate_stream(events(), lambda batch: delivered.append(batch), batch_size=100)
    assert len(delivered) == 1
