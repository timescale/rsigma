#!/usr/bin/env python3
"""Tests for fuzz_corpus_restore.py.

    python3 scripts/fuzz_corpus_restore_test.py
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fuzz_corpus_restore as restore  # noqa: E402

REPO_ID = 1154854390
FORK_ID = 999
WORKFLOW_ID = 271562297
PATH = ".github/workflows/fuzz.yml"
ORIGIN = restore.Origin(repository_id=REPO_ID, default_branch="main", workflow_id=WORKFLOW_ID, workflow_path=PATH)
NAME = "fuzz-corpus-fuzz_parse_yaml"


def run(run_id: int, **overrides) -> dict:
    base = {
        "id": run_id,
        "status": "completed",
        "event": "schedule",
        "head_branch": "main",
        "workflow_id": WORKFLOW_ID,
        "path": PATH,
        "repository": {"id": REPO_ID},
        "head_repository": {"id": REPO_ID},
    }
    base.update(overrides)
    return base


def artifact(run_id: int, artifact_id: int, **overrides) -> dict:
    base = {
        "id": artifact_id,
        "name": NAME,
        "expired": False,
        "workflow_run": {"id": run_id, "repository_id": REPO_ID, "head_repository_id": REPO_ID, "head_branch": "main"},
    }
    base.update(overrides)
    return base


def select(runs: list[dict], artifacts: dict[int, list[dict]], current: int | None = None) -> dict | None:
    return restore.select_artifact(runs, lambda run_id: artifacts.get(run_id, []), NAME, ORIGIN, current)


class SelectionTest(unittest.TestCase):
    def test_picks_newest_trusted_run(self):
        runs = [run(3, event="workflow_dispatch"), run(2)]
        artifacts = {3: [artifact(3, 30)], 2: [artifact(2, 20)]}
        self.assertEqual(select(runs, artifacts)["id"], 30)

    def test_fork_pull_request_on_a_branch_named_main_is_ignored(self):
        fork = run(
            5,
            event="pull_request",
            head_repository={"id": FORK_ID},
        )
        fork_artifact = artifact(5, 50)
        fork_artifact["workflow_run"]["head_repository_id"] = FORK_ID
        runs = [fork, run(2)]
        artifacts = {5: [fork_artifact], 2: [artifact(2, 20)]}
        self.assertEqual(select(runs, artifacts)["id"], 20)

    def test_fork_run_with_a_trusted_event_is_ignored(self):
        fork = run(5, head_repository={"id": FORK_ID})
        self.assertIsNone(select([fork], {5: [artifact(5, 50)]}))

    def test_pull_request_run_is_ignored(self):
        for event in ("pull_request", "pull_request_target", "push", "workflow_run", "merge_group"):
            with self.subTest(event=event):
                self.assertIsNone(select([run(4, event=event)], {4: [artifact(4, 40)]}))

    def test_other_branch_is_ignored(self):
        self.assertIsNone(select([run(4, head_branch="fix/ci-cache-budget")], {4: [artifact(4, 40)]}))

    def test_other_workflow_is_ignored(self):
        cases = [
            run(4, workflow_id=1),
            run(4, path=".github/workflows/ci.yml"),
            run(4, repository={"id": FORK_ID}),
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertIsNone(select([case], {4: [artifact(4, 40)]}))

    def test_unfinished_and_current_runs_are_ignored(self):
        self.assertIsNone(select([run(4, status="in_progress")], {4: [artifact(4, 40)]}))
        self.assertIsNone(select([run(4)], {4: [artifact(4, 40)]}, current=4))

    def test_artifact_must_belong_to_the_run(self):
        cases = [
            artifact(4, 40, expired=True),
            artifact(4, 40, name="fuzz-corpus-other"),
            artifact(9, 40),
            artifact(4, 40, workflow_run={"id": 4, "repository_id": REPO_ID, "head_repository_id": FORK_ID, "head_branch": "main"}),
            artifact(4, 40, workflow_run={"id": 4, "repository_id": REPO_ID, "head_repository_id": REPO_ID, "head_branch": "dev"}),
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertIsNone(select([run(4)], {4: [case]}))

    def test_workflow_path_from_ref(self):
        self.assertEqual(restore.workflow_path("timescale/rsigma/.github/workflows/fuzz.yml@refs/heads/main", "timescale/rsigma"), PATH)
        with self.assertRaises(RuntimeError):
            restore.workflow_path("timescale/rsigma-fork/.github/workflows/fuzz.yml@refs/heads/main", "timescale/rsigma")


def write_zip(path: Path, entries: list[tuple[str, bytes, int]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = mode << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
    return path


REGULAR = stat.S_IFREG | 0o644


class ExtractionTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="fuzz-corpus-test-")
        self.tmp = Path(self._tmp.name)
        self.dest = self.tmp / "corpus"
        self.scratch = self.tmp / "scratch"
        self.scratch.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def extract(self, entries, limits=restore.Limits()):
        archive = write_zip(self.tmp / "corpus.zip", entries)
        return restore.extract(archive, self.dest, limits, self.scratch)

    def test_regular_files_are_restored_and_committed_inputs_kept(self):
        self.dest.mkdir()
        (self.dest / "seed.yml").write_bytes(b"committed")
        added = self.extract([("seed.yml", b"from artifact", REGULAR), ("0a1b2c", b"x", REGULAR)])
        self.assertEqual(added, 1)
        self.assertEqual((self.dest / "seed.yml").read_bytes(), b"committed")
        self.assertEqual((self.dest / "0a1b2c").read_bytes(), b"x")
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_symlink_is_rejected(self):
        with self.assertRaisesRegex(restore.UnsafeArchive, "symlink"):
            self.extract([("ok", b"x", REGULAR), ("link", b"/etc/passwd", stat.S_IFLNK | 0o777)])
        self.assertFalse(self.dest.exists())

    def test_other_file_types_are_rejected(self):
        for mode in (stat.S_IFDIR | 0o755, stat.S_IFIFO | 0o644, stat.S_IFCHR | 0o644):
            with self.subTest(mode=oct(mode)):
                with self.assertRaises(restore.UnsafeArchive):
                    self.extract([("entry", b"", mode)])

    def test_paths_are_rejected(self):
        for name in ("../escape", "sub/file", "/abs", "..", ".hidden", "dir/", "back\\slash", "new\nline", ""):
            with self.subTest(name=name):
                with self.assertRaises(restore.UnsafeArchive):
                    self.extract([(name, b"x", REGULAR)])

    def test_duplicate_entries_are_rejected(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with self.assertRaisesRegex(restore.UnsafeArchive, "twice"):
                self.extract([("a", b"1", REGULAR), ("a", b"2", REGULAR)])

    def test_too_many_files_is_rejected(self):
        limits = restore.Limits(max_files=3)
        with self.assertRaisesRegex(restore.ArchiveTooLarge, "entries"):
            self.extract([(f"f{i}", b"x", REGULAR) for i in range(4)], limits)
        self.assertFalse(self.dest.exists())

    def test_oversized_file_is_rejected(self):
        limits = restore.Limits(max_file_bytes=1024)
        with self.assertRaisesRegex(restore.ArchiveTooLarge, "bytes"):
            self.extract([("big", b"A" * 1025, REGULAR)], limits)

    def test_oversized_total_is_rejected(self):
        limits = restore.Limits(max_file_bytes=1024, max_total_bytes=2048)
        with self.assertRaisesRegex(restore.ArchiveTooLarge, "uncompressed"):
            self.extract([(f"f{i}", b"A" * 1000, REGULAR) for i in range(3)], limits)

    def test_entry_inflating_past_its_header_is_rejected(self):
        archive = write_zip(self.tmp / "corpus.zip", [("bomb", b"A" * 4096, REGULAR)])
        data = bytearray(archive.read_bytes())
        # Rewrite the declared uncompressed size in both headers to 16 bytes.
        with zipfile.ZipFile(archive) as parsed:
            info = parsed.getinfo("bomb")
        local = info.header_offset
        data[local + 22:local + 26] = (16).to_bytes(4, "little")
        central = data.rfind(b"PK\x01\x02")
        data[central + 24:central + 28] = (16).to_bytes(4, "little")
        archive.write_bytes(bytes(data))
        limits = restore.Limits(max_file_bytes=1024)
        with self.assertRaises((restore.ArchiveTooLarge, zipfile.BadZipFile)):
            restore.extract(archive, self.dest, limits, self.scratch)
        self.assertFalse((self.dest / "bomb").exists())

    def test_symlinked_destination_is_rejected(self):
        real = self.tmp / "elsewhere"
        real.mkdir()
        self.dest.symlink_to(real)
        with self.assertRaises(restore.UnsafeArchive):
            self.extract([("a", b"1", REGULAR)])
        self.assertEqual(list(real.iterdir()), [])

    def test_main_exit_codes(self):
        archive = write_zip(self.tmp / "unsafe.zip", [("link", b"x", stat.S_IFLNK | 0o777)])
        args = ["--target", "fuzz_parse_yaml", "--dest", str(self.dest), "--scratch", str(self.scratch)]
        self.assertEqual(restore.main(args + ["--zip", str(archive)]), 1)
        big = write_zip(self.tmp / "big.zip", [(f"f{i}", b"x", REGULAR) for i in range(3)])
        original = restore.Limits
        restore.Limits = lambda: original(max_files=2)
        try:
            self.assertEqual(restore.main(args + ["--zip", str(big)]), 0)
        finally:
            restore.Limits = original
        self.assertFalse(self.dest.exists())
        good = write_zip(self.tmp / "good.zip", [("a", b"1", REGULAR)])
        self.assertEqual(restore.main(args + ["--zip", str(good)]), 0)
        self.assertEqual((self.dest / "a").read_bytes(), b"1")


FAKE_GH = """#!/bin/sh
n=$(cat "$FAKE_GH_STATE/count" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$FAKE_GH_STATE/count"
if [ "$n" -le "$FAKE_GH_FAILURES" ]; then
    printf '{"message":"partial"}'
    echo "$FAKE_GH_ERROR" >&2
    exit 1
fi
printf '%s' "$FAKE_GH_BODY"
"""


class RetryTest(unittest.TestCase):
    """`gh api` calls against a fake `gh` that fails a set number of times."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        gh = self.tmp / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        self.env = {
            "PATH": f"{self.tmp}{os.pathsep}{os.environ['PATH']}",
            "FAKE_GH_STATE": str(self.tmp),
            "FAKE_GH_FAILURES": "0",
            "FAKE_GH_ERROR": "gh: HTTP 503",
            "FAKE_GH_BODY": '{"ok": 1}',
        }
        self.saved = {key: os.environ.get(key) for key in self.env}
        os.environ.update(self.env)
        self.sleeps: list[float] = []

    def tearDown(self):
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._tmp.cleanup()

    def fail_first(self, failures: int, error: str = "gh: HTTP 503"):
        os.environ["FAKE_GH_FAILURES"] = str(failures)
        os.environ["FAKE_GH_ERROR"] = error

    def calls(self) -> int:
        return int((self.tmp / "count").read_text())

    def test_server_errors_are_retried_with_backoff(self):
        self.fail_first(2)
        self.assertEqual(restore.gh_json("repos/x", sleep=self.sleeps.append), {"ok": 1})
        self.assertEqual(self.sleeps, [5, 10])
        self.assertEqual(self.calls(), 3)

    def test_rate_limit_and_dropped_connection_are_retried(self):
        for error in ("gh: HTTP 429", "error connecting to api.github.com"):
            (self.tmp / "count").unlink(missing_ok=True)
            self.fail_first(1, error)
            self.assertEqual(restore.gh_json("repos/x", sleep=self.sleeps.append), {"ok": 1}, error)
            self.assertEqual(self.calls(), 2, error)

    def test_client_errors_are_not_retried(self):
        self.fail_first(5, "gh: Not Found (HTTP 404)")
        with self.assertRaises(restore.GhError):
            restore.gh_json("repos/x", sleep=self.sleeps.append)
        self.assertEqual(self.sleeps, [])
        self.assertEqual(self.calls(), 1)

    def test_retries_are_bounded(self):
        self.fail_first(100)
        with self.assertRaises(restore.GhError) as caught:
            restore.gh_json("repos/x", sleep=self.sleeps.append)
        self.assertIn("HTTP 503", str(caught.exception))
        self.assertEqual(self.sleeps, [5, 10, 20])
        self.assertEqual(self.calls(), restore.ATTEMPTS)

    def test_download_retry_discards_the_failed_body(self):
        self.fail_first(1)
        os.environ["FAKE_GH_BODY"] = "corpus"
        out = self.tmp / "corpus.zip"
        sha256 = restore.download("repos/x/zip", out, 1 << 20, sleep=self.sleeps.append)
        self.assertEqual(out.read_bytes(), b"corpus")
        self.assertEqual(sha256, hashlib.sha256(b"corpus").hexdigest())
        self.assertEqual(self.sleeps, [5])


if __name__ == "__main__":
    unittest.main()
