#!/usr/bin/env python3
"""Measure pySigma and rsigma matching throughput.

The script is not part of CI. It loads SigmaHQ rules and prints a Markdown
table for SigmaMatcher, RSigmaMatcher, rsigma.Engine (evaluate_batch,
evaluate_ndjson, evaluate_stream), and rsigma.Daemon on detection events, and
for SigmaMatcher, RSigmaMatcher, and rsigma.CorrelationEngine on correlation
events. Events come from scripts/perf/gen_events.py.

Every row runs in its own process, so the peak RSS column is that row's own
peak, including the interpreter, pySigma, and the parsed rules. "convert s" is
the pySigma to IR conversion and "load s" the time to build the matcher or
engine from the parsed rules (SigmaMatcher and RSigmaMatcher include their own
conversion in it, and load with collect_errors=True, so each skips the rules it
cannot compile). Throughput is the best of --repeat passes over the events;
correlation rows and the Daemon row run once, because they keep state. The
Daemon row times pushing every event until stop() returns.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import random
import resource
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from multiprocessing import get_context
from pathlib import Path
from queue import Empty
from typing import Any

DETECTION_ENGINES = [
    "SigmaMatcher",
    "RSigmaMatcher",
    "rsigma.Engine.evaluate_batch",
    "rsigma.Engine.evaluate_ndjson",
    "rsigma.Engine.evaluate_stream",
    "rsigma.Daemon",
]
CORRELATION_ENGINES = ["SigmaMatcher", "RSigmaMatcher", "rsigma.CorrelationEngine"]
START = datetime(2026, 1, 1, tzinfo=UTC)


def _gen_events() -> Any:
    path = Path(__file__).resolve().parents[1] / "gen_events.py"
    spec = importlib.util.spec_from_file_location("gen_events", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _peak_rss_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return usage / (1024 * 1024) if sys.platform == "darwin" else usage / 1024


def _detection_rules(corpus: str, count: int) -> Any:
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule

    collection = SigmaCollection.load_ruleset([corpus], collect_errors=True)
    rules = sorted(
        (rule for rule in collection.rules if isinstance(rule, SigmaRule)),
        key=lambda rule: str(rule.source),
    )
    return SigmaCollection(rules[:count], resolve_references=False)


def _correlation_rules(count: int) -> Any:
    from sigma.collection import SigmaCollection

    documents = []
    for index in range(count):
        documents.append(
            f"""title: Failed logon {index}
name: failed_logon_{index}
logsource: {{product: windows, category: authentication}}
detection:
    selection:
        EventType: authentication_failure
    condition: selection
---
title: Repeated failed logons {index}
correlation:
    type: event_count
    rules: [failed_logon_{index}]
    group-by: [User]
    timespan: 5m
    condition: {{gte: 5}}
"""
        )
    return SigmaCollection.from_yaml("---\n".join(documents))


def _events(workload: str, count: int) -> list[dict[str, Any]]:
    gen_events = _gen_events()
    if workload == "correlation":
        rng = random.Random(107)
        return [gen_events.correlation_event(rng, index) for index in range(count)]
    seed, generate = gen_events.LANES["structured_windows"]
    rng = random.Random(seed)
    return [generate(rng) for _ in range(count)]


def _logsource(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "product": data.get("product"),
        "category": data.get("category"),
        "service": None,
    }


def _best(passes: int, run: Any) -> float:
    best = float("inf")
    for _ in range(passes):
        start = time.perf_counter()
        run()
        best = min(best, time.perf_counter() - start)
    return best


def _measure(spec: dict[str, Any]) -> dict[str, Any]:
    from sigma.matching import Event, EventLogSource

    workload, engine, rules = spec["workload"], spec["engine"], spec["rules"]
    collection = (
        _correlation_rules(rules)
        if workload == "correlation"
        else _detection_rules(spec["corpus"], rules)
    )
    data = _events(workload, spec["events"])
    timestamps = [START + timedelta(seconds=index) for index in range(len(data))]
    events = [
        Event(timestamp, EventLogSource(**_logsource(item)), item)
        for timestamp, item in zip(timestamps, data, strict=True)
    ]
    convert_s: float | None = None
    passes = spec["repeat"]

    if engine in ("SigmaMatcher", "RSigmaMatcher"):
        if engine == "SigmaMatcher":
            from sigma.matching import SigmaMatcher as matcher_class
        else:
            from sigma.backends.rsigma.matching import RSigmaMatcher as matcher_class
        start = time.perf_counter()
        matcher = matcher_class(collection, collect_errors=True)
        load_s = time.perf_counter() - start
        if workload == "correlation":
            passes = 1
        seconds = _best(passes, lambda: matcher.bulk_match(events))
    else:
        import rsigma
        from sigma.backends.rsigma.rsigma import RSigmaBackend

        start = time.perf_counter()
        document = json.dumps(RSigmaBackend().convert(collection))
        convert_s = time.perf_counter() - start
        epochs = [int(timestamp.timestamp()) for timestamp in timestamps]
        logsources = [_logsource(item) for item in data]
        if engine == "rsigma.CorrelationEngine":
            start = time.perf_counter()
            correlation = rsigma.CorrelationEngine()
            correlation.add_ir(document)
            load_s = time.perf_counter() - start
            seconds = _best(
                1,
                lambda: correlation.process_batch(
                    data, timestamps=epochs, logsources=logsources
                ),
            )
        elif engine == "rsigma.Daemon":
            load_s, seconds = _daemon(document, data)
        else:
            start = time.perf_counter()
            evaluator = rsigma.Engine()
            evaluator.add_ir(document)
            load_s = time.perf_counter() - start
            if engine == "rsigma.Engine.evaluate_batch":
                seconds = _best(
                    passes, lambda: evaluator.evaluate_batch(data, logsources)
                )
            elif engine == "rsigma.Engine.evaluate_ndjson":
                text = "\n".join(json.dumps(item) for item in data)
                seconds = _best(passes, lambda: evaluator.evaluate_ndjson(text))
            else:
                seconds = _best(
                    passes,
                    lambda: evaluator.evaluate_stream(
                        iter(data),
                        lambda batch: None,
                        batch_size=1000,
                        logsources=logsources,
                    ),
                )
    return {
        **spec,
        "convert_s": convert_s,
        "load_s": load_s,
        "events_per_s": len(data) / seconds if seconds else 0.0,
        "eval_s": seconds,
        "rss_mb": _peak_rss_mb(),
    }


def _daemon(document: str, data: list[dict[str, Any]]) -> tuple[float, float]:
    import rsigma

    def on_results(batch: list[Any]) -> None:
        pass

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "rules.json"
        path.write_text(document, encoding="utf-8")
        daemon = rsigma.Daemon(["--rules", str(path)], on_results=on_results)
        start = time.perf_counter()
        daemon.start()
        load_s = time.perf_counter() - start
        start = time.perf_counter()
        daemon.push_many(data)
        daemon.stop()
        seconds = time.perf_counter() - start
    return load_s, seconds


def _child(spec: dict[str, Any], queue: Any) -> None:
    try:
        queue.put(_measure(spec))
    except Exception as error:  # noqa: BLE001
        queue.put({"error": repr(error)})


def _isolated(spec: dict[str, Any], timeout: float) -> dict[str, Any]:
    context = get_context("spawn")
    queue = context.Queue()
    process = context.Process(target=_child, args=(spec, queue))
    process.start()
    try:
        return dict(queue.get(timeout=timeout))
    except Empty:
        return {"error": f"timed out after {timeout:.0f} seconds"}
    finally:
        process.join(5)
        if process.is_alive():
            process.kill()


def _row(result: dict[str, Any]) -> str:
    convert = "" if result["convert_s"] is None else f"{result['convert_s']:.3f}"
    return (
        f"| {result['workload']} | {result['engine']} | {result['rules']} | {convert} | "
        f"{result['load_s']:.3f} | {result['events']} | {result['events_per_s']:,.0f} | "
        f"{result['rss_mb']:.0f} |"
    )


def _dominance(results: list[dict[str, Any]], events: int) -> str:
    rows = sorted(
        (
            result
            for result in results
            if result["workload"] == "detection"
            and result["engine"] == "rsigma.Engine.evaluate_batch"
        ),
        key=lambda result: result["rules"],
    )
    for result in rows:
        if result["eval_s"] > result["convert_s"]:
            return (
                f"Evaluating {events} events with rsigma.Engine.evaluate_batch takes longer than "
                f"converting the rules from {result['rules']} rules on."
            )
    return (
        f"Converting the rules takes longer than evaluating {events} events with "
        "rsigma.Engine.evaluate_batch at every measured rule count."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True, help="SigmaHQ rules directory")
    parser.add_argument(
        "--rules", default="500,1000,2000", help="comma-separated rule counts"
    )
    parser.add_argument(
        "--correlations",
        default="10,100",
        help="comma-separated correlation rule counts",
    )
    parser.add_argument("--events", type=int, default=10_000, help="events per row")
    parser.add_argument(
        "--repeat", type=int, default=3, help="passes per row; the best counts"
    )
    parser.add_argument(
        "--timeout", type=float, default=600, help="seconds allowed per row"
    )
    parser.add_argument("--output", help="write the Markdown table to this file")
    args = parser.parse_args()

    specs = [
        {"workload": "detection", "engine": engine, "rules": int(count)}
        for count in args.rules.split(",")
        for engine in DETECTION_ENGINES
    ] + [
        {"workload": "correlation", "engine": engine, "rules": int(count)}
        for count in args.correlations.split(",")
        for engine in CORRELATION_ENGINES
    ]
    results = []
    for spec in specs:
        spec.update(corpus=args.corpus, events=args.events, repeat=args.repeat)
        result = _isolated(spec, args.timeout)
        label = f"{spec['workload']} {spec['engine']} at {spec['rules']} rules"
        if "error" in result:
            print(f"{label} failed: {result['error']}", file=sys.stderr)
            continue
        results.append(result)
        print(f"measured {label}", file=sys.stderr)
    lines = [
        "| workload | engine | rules | convert s | load s | events | events/s | peak RSS MB |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        *(_row(result) for result in results),
        "",
        _dominance(results, args.events),
    ]
    table = "\n".join(lines) + "\n"
    print(table)
    if args.output:
        Path(args.output).write_text(table, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
