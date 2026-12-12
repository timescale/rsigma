"""Offline eval controls. See baseline-eval.sh for the public interface."""

import csv
import os
import random
import re
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from statistics import median
from time import perf_counter


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VARIANTS = {
    "baseline": (),
    "logsource": ("--logsource-routing",),
    "ac": ("--cross-rule-ac",),
    "logsource+ac": ("--logsource-routing", "--cross-rule-ac"),
}


def run(command, path, mode, workers):
    env = dict(os.environ, RAYON_NUM_THREADS=str(workers))
    if mode != "stdin":
        command = [*command, "-e", f"@{path}"]
    stdin = path if mode == "stdin" else os.devnull
    with open(stdin, "rb") as source, tempfile.TemporaryFile() as diagnostics:
        start = perf_counter()
        with subprocess.Popen(
            command, env=env, stdin=source, stdout=subprocess.PIPE, stderr=diagnostics
        ) as child:
            matches = int(subprocess.check_output(["wc", "-l"], stdin=child.stdout))
        wall = perf_counter() - start
        diagnostics.seek(0)
        stderr = diagnostics.read().decode(errors="replace")
        if child.returncode or "Error reading EVTX record" in stderr:
            raise SystemExit(stderr or f"eval exited {child.returncode}")

    records = None
    if mode == "evtx":
        # Count records, not findings or the EVTX header's next record ID.
        summary = re.search(r"^Processed (\d+) EVTX records,", stderr, re.M)
        if not summary or not int(summary[1]):
            raise SystemExit(f"missing or empty EVTX summary: {stderr}")
        records = int(summary[1])
    return wall, records, matches


def rates(events, times):
    rng = random.Random(0)
    bootstrap = sorted(median(rng.choices(times, k=len(times))) for _ in range(10000))
    return [f"{events / t:.0f}" for t in (median(times), bootstrap[9750], bootstrap[250])]


def repeat_ndjson(source, path, repeat):
    events = 0
    with source.open("rb") as stream, path.open("wb") as dest:
        for _ in range(repeat):
            stream.seek(0)
            for line in stream:
                dest.write(line if line.endswith(b"\n") else line + b"\n")
                events += 1
    if not events:
        raise SystemExit(f"empty lane: {source}")
    return events


def matrix(fixtures, lanes, workers, repeat, runs, tmp, samples):
    binary = os.getenv("RSIGMA") or str(ROOT / "target/release/rsigma")
    evaluate = [binary, "engine", "eval"]
    extended = bool(workers) or "evtx" in lanes
    suffix = ["input_mode", "workers", "wall_s"] if extended else []
    summary = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    metrics = ["events", "matches", "load_s", "eval_s", "eps"]
    summary.writerow(["lane", "variant", *metrics, "eps_ci_low", "eps_ci_high", *suffix])
    if samples:
        samples.writerow(["lane", "variant", "run", *metrics, *suffix])

    empty = tmp / "empty.ndjson"
    empty.touch()
    loads = {}
    for lane in lanes:
        events = None
        expected = {}
        if lane == "evtx":
            source = os.getenv("EVTX_FILE")
            path = Path(source or ROOT / "crates/rsigma-runtime/tests/fixtures/security.evtx")
            rules = os.getenv("EVTX_RULES") or HERE / "fixtures/evtx.yml"
            lane = "evtx" if source else "evtx_smoke"
            if not source and not os.getenv("EVTX_RULES"):
                expected["baseline"] = (2261, 963)
            # Older releases only emit nested records. Probe once, outside timing.
            help_text = subprocess.check_output([*evaluate, "--help"])
            flags = ["--evtx-shape", "nested"] if b"--evtx-shape" in help_text else []
            cases = [("baseline", "evtx", n) for n in workers or [1]]
        else:
            rules = fixtures / "sigma/rules"
            path = tmp / "stream.ndjson"
            source = fixtures / "events" / f"{lane}.ndjson"
            events = repeat_ndjson(source, path, repeat)
            flags = ["--quiet"]
            cases = [(name, "stdin", 1) for name in VARIANTS]
            cases.extend(("baseline", "ndjson", n) for n in workers)

        for variant, mode, n in cases:
            command = [
                *evaluate, "-r", rules, "--output-format", "ndjson", *flags, *VARIANTS[variant]
            ]
            load = 0.0
            # Short passes and native files measure launch to exit. Never
            # subtract a noisy startup estimate or fake an empty EVTX file.
            if mode != "evtx" and events > 10_000:
                key = (variant, mode, n)
                if key not in loads:
                    run(command, empty, mode, n)
                    loads[key] = median(run(command, empty, mode, n)[0] for _ in range(3))
                load = loads[key]

            times = []
            for i in range(1, runs + 1):
                wall, records, matches = run(command, path, mode, n)
                if mode == "evtx":
                    events = records
                counts = (events, matches)
                if expected.setdefault(variant, counts) != counts:
                    raise SystemExit(
                        f"{lane}/{variant}/{mode}/{n}: expected {expected[variant]}, got {counts}"
                    )
                elapsed = wall - load
                if elapsed <= 0:
                    raise SystemExit(f"{lane}/{variant}: load exceeded elapsed time; increase REPEAT")
                times.append(elapsed)
                if samples:
                    extra = [mode, n, f"{wall:.6f}"] if extended else []
                    samples.writerow([
                        lane, variant, i, events, matches, f"{load:.6f}",
                        f"{elapsed:.6f}", f"{events / elapsed:.0f}", *extra,
                    ])
            evaluated = median(times)
            extra = [mode, n, f"{evaluated + load:.6f}"] if extended else []
            summary.writerow([
                lane, variant, events, matches, f"{load:.2f}", f"{evaluated:.2f}",
                *rates(events, times), *extra,
            ])


def main():
    fixtures = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target/perf-fixtures"
    lanes = sys.argv[2:] or ["raw_windows", "structured_windows"]
    if len(lanes) == 1:
        lanes = lanes[0].split()
    workers = [int(n) for n in os.getenv("FILE_WORKERS", "").split()]
    repeat = int(os.getenv("REPEAT", "10"))
    runs = int(os.getenv("RUNS", "3"))
    if min(repeat, runs, *workers) < 1:
        raise SystemExit("REPEAT, RUNS and FILE_WORKERS must be positive")
    if not lanes or len(set(lanes)) != len(lanes) or len(set(workers)) != len(workers):
        raise SystemExit("expected unique lanes and worker counts")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        samples = None
        if output := os.getenv("SAMPLES_FILE"):
            handle = stack.enter_context(open(output, "w", encoding="utf-8", newline=""))
            samples = csv.writer(handle, delimiter="\t", lineterminator="\n")
        matrix(fixtures, lanes, workers, repeat, runs, Path(tmp), samples)


if __name__ == "__main__":
    main()
