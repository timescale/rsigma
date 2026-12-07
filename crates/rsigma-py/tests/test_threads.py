import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import rsigma

RULE = "title: Whoami\nid: whoami\nlogsource:\n    product: windows\ndetection:\n    selection:\n        CommandLine|contains: whoami\n    condition: selection\n"
EVENT = {"CommandLine": "cmd /c whoami", "product": "windows"}


def engine():
    e = rsigma.Engine()
    e.add_yaml(RULE)
    return e


def test_shared_engine_eight_threads():
    e = engine()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: e.evaluate(EVENT), range(64)))
    assert all(batch and batch[0]["rule_title"] == "Whoami" for batch in results)


def test_gil_released_during_batch():
    e = rsigma.Engine()
    e.add_yaml("---\n".join(RULE.replace("id: whoami", f"id: whoami-{index}") for index in range(50)))
    samples = []
    stop = threading.Event()

    def spin():
        while not stop.is_set():
            samples.append(time.perf_counter())
            time.sleep(0.001)

    thread = threading.Thread(target=spin, daemon=True)
    thread.start()
    while not samples:
        time.sleep(0.001)
    events = [EVENT] * 1_000
    while True:
        started = time.perf_counter()
        e.evaluate_batch(events)
        finished = time.perf_counter()
        if finished - started > 0.2 or len(events) >= 1_000_000:
            break
        events *= 4
    stop.set()
    thread.join(timeout=5)
    during = [sample for sample in samples if started < sample < finished]
    duration = finished - started
    assert during, "the other thread never ran during evaluate_batch"
    assert during[0] - started < duration / 2, "the other thread only ran after evaluate_batch finished"


def test_correlation_engine_concurrent_use_raises():
    e = rsigma.CorrelationEngine(emit_detections=True)
    e.add_yaml(RULE)
    inside = threading.Event()
    attempted = threading.Event()

    def hold_borrow(_batch):
        inside.set()
        attempted.wait(timeout=10)

    thread = threading.Thread(target=lambda: e.process_stream([EVENT], hold_borrow))
    thread.start()
    assert inside.wait(timeout=10)
    try:
        with pytest.raises(RuntimeError):
            e.process(EVENT)
    finally:
        attempted.set()
        thread.join(timeout=10)
    assert e.process(EVENT)
