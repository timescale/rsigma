import datetime
import json

import pytest

import rsigma

RULES = "title: Login\nid: login\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 4625\n    condition: selection\n---\ntitle: Many logins\nid: many\ncorrelation:\n    type: event_count\n    rules: [login]\n    group-by: [User]\n    timespan: 5m\n    condition:\n        gte: 2\n"
EVENT = {"EventID": 4625, "User": "alice", "product": "windows"}


def engine(**kwargs):
    e = rsigma.CorrelationEngine(**kwargs)
    e.add_yaml(RULES)
    return e


def test_event_count_login_correlation():
    e = engine(emit_detections=True)
    e.process_at(EVENT, 1000)
    results = e.process_at(EVENT, 1001)
    assert any(item["rule_title"] == "Many logins" for item in results)


def test_emit_detections_both_ways():
    for emit in (True, False):
        e = engine(emit_detections=emit)
        first = e.process_at(EVENT, 1000)
        assert bool(first) is emit


def test_refs_mode_event_ids():
    e = engine(correlation_event_mode="refs")
    e.process_at(EVENT, 1000, event_id="h1")
    results = e.process_at(EVENT, 1001, event_id="h2")
    correlation = next(item for item in results if item["rule_title"] == "Many logins")
    assert correlation["event_refs"][0]["id"] == "h1"


def test_unclamped_future_timestamps():
    e = engine(clamp_future_timestamps=False)
    now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    e.process_at(EVENT, now + 3600)
    results = e.process_at(EVENT, now + 3601)
    assert any(item["rule_title"] == "Many logins" for item in results)


def test_temporal_from_add_ir():
    document = rsigma.lower(RULES).document
    e = rsigma.CorrelationEngine(emit_detections=True)
    e.add_ir(document)
    e.process_at(EVENT, 1000)
    assert e.process_at(EVENT, 1001)


def test_export_import_continues_window():
    e = engine()
    e.process_at(EVENT, 1000)
    state = e.export_state()
    restored = engine()
    restored.import_state(state)
    results = restored.process_at(EVENT, 1001)
    assert any(item["rule_title"] == "Many logins" for item in results)


def test_rejected_snapshot_raises_state_error():
    e = engine()
    with pytest.raises(rsigma.StateError):
        e.import_state({"version": 99})


def test_unknown_config_key():
    with pytest.raises(ValueError):
        rsigma.CorrelationEngine(config={"nope": 1})


def test_naive_datetime_is_utc():
    naive = datetime.datetime(2024, 1, 1, 0, 0, 0)
    aware = datetime.datetime(2024, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    first = engine()
    first.process_at(EVENT, naive)
    second = engine()
    second.process_at(EVENT, aware)
    assert first.export_state() == second.export_state()


def test_process_stream_matches_batch():
    events = [EVENT, EVENT]
    timestamps = [1000, 1001]
    e = engine()
    expected = e.process_batch(events, timestamps=timestamps)
    streamed = []
    e = engine()
    total = e.process_stream(
        events,
        lambda batch: streamed.append(batch),
        batch_size=1,
        timestamps=timestamps,
    )
    flat = [item for batch in streamed for item in batch]
    assert total == len(flat)
    assert flat == [item for batch in expected for item in batch]


def test_add_yaml_syntax_error_raises_parse_error(tmp_path):
    with pytest.raises(rsigma.ParseError) as caught:
        rsigma.CorrelationEngine().add_yaml("title: [unterminated")
    assert caught.value.diagnostics[0]["kind"] == "yaml_syntax"
    (tmp_path / "bad.yml").write_text("title: [unterminated")
    for add in (rsigma.CorrelationEngine().add_file, rsigma.CorrelationEngine().add_directory):
        with pytest.raises(rsigma.ParseError) as caught:
            add(tmp_path / "bad.yml" if add.__name__ == "add_file" else tmp_path)
        assert caught.value.diagnostics


def test_add_ir_bytes_and_paths(tmp_path):
    document = rsigma.lower(RULES).document
    (tmp_path / "rules.json").write_text(document)
    loaded = [rsigma.CorrelationEngine() for _ in range(3)]
    loaded[0].add_ir(document.encode())
    loaded[1].add_file(tmp_path / "rules.json")
    loaded[2].add_directory(tmp_path)
    for e in loaded:
        e.process_at(EVENT, 1000)
        assert any(item["rule_title"] == "Many logins" for item in e.process_at(EVENT, 1001))
    with pytest.raises(TypeError):
        rsigma.CorrelationEngine().add_ir(1)


def test_process_stream_checks_side_iterables():
    for keyword, values in [
        ("timestamps", [1000, 1001, 1002]),
        ("logsources", [None, None, None]),
        ("event_ids", ["a", "b", "c"]),
    ]:
        with pytest.raises(ValueError, match=f"{keyword} must match events in length"):
            engine().process_stream([EVENT, EVENT], lambda batch: None, **{keyword: iter(values)})
        with pytest.raises(ValueError, match=f"{keyword} must match events in length"):
            engine().process_stream([EVENT, EVENT, EVENT], lambda batch: None, **{keyword: iter(values[:2])})


def test_event_ids_must_be_strings():
    e = engine(correlation_event_mode="refs")
    with pytest.raises(TypeError):
        e.process_batch([EVENT], timestamps=[1000], event_ids=[1])
    with pytest.raises(TypeError):
        e.process_stream([EVENT], lambda batch: None, timestamps=[1000], event_ids=[1])
    with pytest.raises(TypeError):
        e.process_at(EVENT, 1000, event_id=1)
    e.process_batch([EVENT, EVENT], timestamps=[1000, 1000], event_ids=[None, "h2"])
    results = e.process_at(EVENT, 1001, event_id="h3")
    correlation = next(item for item in results if item["rule_title"] == "Many logins")
    assert [ref.get("id") for ref in correlation["event_refs"]] == [None, "h2", "h3"]


def test_argument_types_and_values():
    for config in ("x", [("timeout", 1)]):
        with pytest.raises(TypeError):
            rsigma.CorrelationEngine(config=config)
    for workers in (0, -1):
        with pytest.raises(ValueError):
            rsigma.CorrelationEngine(workers=workers)
    e = engine()
    with pytest.raises(TypeError):
        e.process_batch((EVENT,))
    with pytest.raises(TypeError):
        e.process_batch([EVENT], timestamps=(1000,))
    with pytest.raises(TypeError):
        e.process_batch([EVENT], logsources=(None,))
    with pytest.raises(ValueError):
        e.process_batch([EVENT], timestamps=[])
    with pytest.raises(ValueError):
        e.process_at(EVENT, 2**70)
    with pytest.raises(TypeError):
        e.process_at(EVENT, "1000")
    with pytest.raises(TypeError):
        e.process_ndjson(1)
    with pytest.raises(ValueError):
        e.process_stream([EVENT], lambda batch: None, batch_size=0)


def test_process_ndjson_bytes():
    data = (json.dumps(EVENT) + "\n").encode()
    assert engine(emit_detections=True).process_ndjson(data) == engine(emit_detections=True).process_ndjson(data.decode())
    with pytest.raises(rsigma.EvalError, match="line 1"):
        engine().process_ndjson(b"\xff\n")
