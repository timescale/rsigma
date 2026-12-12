"""Run with python3 scripts/perf/test_baseline_eval.py. No build or downloads."""

import csv
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import baseline_eval as bench


class OfflineControls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "events").mkdir()
        (self.root / "events/test.ndjson").write_text("{}\n{}")
        self.stdout = io.StringIO()
        self.samples = io.StringIO()

    def matrix(self, lanes, workers, repeat=1):
        with redirect_stdout(self.stdout), patch.dict(os.environ, EVTX_FILE="", EVTX_RULES=""):
            bench.matrix(self.root, lanes, workers, repeat, 1, self.root,
                         csv.writer(self.samples, delimiter="\t"))
        return list(csv.DictReader(self.stdout.getvalue().splitlines(), delimiter="\t"))

    def test_file_controls_and_shape_probe(self):
        def evaluate(command, path, mode, n):
            if mode == "evtx":
                self.assertEqual(command[-2:], ["--evtx-shape", "nested"])
                return 0.03, 2261, 963
            self.assertNotIn("--evtx-shape", command)
            self.assertEqual(path.read_bytes(), b"{}\n" * 4)
            return 0.02, None, 0

        with patch.object(bench, "run", side_effect=evaluate), \
                patch.object(subprocess, "check_output", return_value=b"--evtx-shape") as probe:
            rows = self.matrix(["test", "evtx"], [1, 8], repeat=2)
        probe.assert_called_once()
        self.assertEqual(
            [(r["input_mode"], r["workers"]) for r in rows],
            [("stdin", "1")] * 4 + [("ndjson", "1"), ("ndjson", "8"), ("evtx", "1"), ("evtx", "8")],
        )
        self.assertTrue(all(float(r["load_s"]) == 0 for r in rows))
        self.assertEqual([r["events"] for r in rows], ["4"] * 6 + ["2261"] * 2)
        raw = list(csv.DictReader(self.samples.getvalue().splitlines(), delimiter="\t"))
        self.assertEqual([r["workers"] for r in raw], [r["workers"] for r in rows])

    def test_old_release_and_smoke_mismatch(self):
        with patch.object(subprocess, "check_output", return_value=b"--event"), \
                patch.object(bench, "run", return_value=(0.1, 2261, 0)) as run:
            with self.assertRaisesRegex(SystemExit, "expected"):
                self.matrix(["evtx"], [1])
        self.assertNotIn("--evtx-shape", run.call_args.args[0])

    def test_load_control_matches_flags_mode_and_workers(self):
        loads = set()

        def evaluate(command, path, mode, n):
            key = (tuple(command), mode, n)
            if not path.stat().st_size:
                loads.add(key)
                return 0.4, None, 0
            self.assertIn(key, loads)
            return 1.4, None, 1

        with patch.object(bench, "run", side_effect=evaluate):
            rows = self.matrix(["test"], [1, 8], repeat=6000)
        self.assertEqual(len(loads), 6)
        self.assertTrue(all(r["eval_s"] == "1.00" for r in rows))

    def compare(self, base, head):
        before, after = self.root / "base.tsv", self.root / "head.tsv"
        before.write_text(base)
        after.write_text(head)
        return subprocess.run(
            [bench.HERE / "check-regression.py", before, after],
            capture_output=True, text=True, env=dict(os.environ, GITHUB_STEP_SUMMARY=""),
        )

    def test_legacy_and_daemon(self):
        with patch.object(bench, "run", return_value=(1, None, 0)):
            self.matrix(["test"], [])
        legacy = self.stdout.getvalue()
        self.assertNotIn("input_mode", legacy + self.samples.getvalue())
        daemon = "lane\tvariant\tevents\tmatches\teps\nall-match\tstdout\t10\t10\t100\n"
        for tsv in (legacy, daemon):
            result = self.compare(tsv, tsv)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("Workers", result.stdout)

    def test_regression_keys_and_duplicates(self):
        header = "lane\tvariant\tevents\tmatches\teps\tinput_mode\tworkers\n"
        row = "test\tbaseline\t10\t2\t100\t"
        rows = header + row + "stdin\t1\n" + row + "ndjson\t1\n" + row + "ndjson\t8\n"
        self.assertIn("ndjson | 8", self.compare(rows, rows).stdout)
        self.assertIn("duplicate row", self.compare(rows, rows + row + "ndjson\t1\n").stderr)
        self.assertIn("row mismatch", self.compare(rows, rows.replace("8", "4")).stderr)
        slower = rows.replace("100\tndjson\t1", "20\tndjson\t1")
        self.assertIn("below", self.compare(rows, slower).stderr)


if __name__ == "__main__":
    unittest.main()
