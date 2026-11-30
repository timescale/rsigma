#!/usr/bin/env python3
"""Restore a fuzz target's corpus from the last trusted run of the fuzz workflow.

    python3 scripts/fuzz_corpus_restore.py --target fuzz_parse_yaml \
        --dest fuzz/corpus/fuzz_parse_yaml

The corpus artifact is taken only from a completed `schedule` or
`workflow_dispatch` run of this same workflow file, on this repository's
default branch, whose head repository is this repository. Runs from any other
event (a pull request can upload an artifact under the same name), branch,
fork, or workflow are never considered.

The archive is checked before anything is written: every entry must be a
regular file with a plain name (no directories, symlinks, or path
separators), and the entry count, each file's size, and the total size are
capped. Accepted files are extracted to a temporary directory and then moved
into the destination, where files already present (the committed inputs) are
kept.

Environment (set by GitHub Actions): GITHUB_REPOSITORY, GITHUB_REPOSITORY_ID,
GITHUB_WORKFLOW_REF, GITHUB_RUN_ID, and GH_TOKEN for the `gh` CLI.

`--zip PATH` skips the artifact lookup and extracts a local archive, for
testing the extraction on a downloaded artifact.

A `gh api` call that fails with a server error, a rate limit, or no HTTP
status at all (a dropped connection) is tried up to four times.

Exits 0 when a corpus was restored, when no trusted corpus exists, or when the
newest trusted corpus exceeds the size caps (the run then starts from the
committed inputs). Exits 1 when the archive is malformed or unsafe, its
digest does not match the one GitHub recorded, or the API still fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

TRUSTED_EVENTS = frozenset({"schedule", "workflow_dispatch"})
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}")
CHUNK = 1 << 16
# Only the newest runs are worth a lookup; an older corpus has expired or been
# superseded.
MAX_RUNS = 20
# Tries per `gh api` call, waiting 5, 10, then 20 seconds between them.
ATTEMPTS = 4
BACKOFF_SECONDS = 5


@dataclass(frozen=True)
class Limits:
    max_files: int = 50_000
    max_file_bytes: int = 1 << 20
    max_total_bytes: int = 256 << 20


@dataclass(frozen=True)
class Origin:
    """What a trusted run looks like."""

    repository_id: int
    default_branch: str
    workflow_id: int
    workflow_path: str


class UnsafeArchive(Exception):
    """The archive cannot have come from a legitimate corpus upload."""


class ArchiveTooLarge(Exception):
    """The archive is well formed but exceeds the caps."""


def workflow_path(workflow_ref: str, repository: str) -> str:
    """`owner/repo/.github/workflows/fuzz.yml@refs/heads/main` -> `.github/workflows/fuzz.yml`."""
    prefix = f"{repository}/"
    path, sep, _ = workflow_ref.partition("@")
    if not sep or not path.startswith(prefix):
        raise RuntimeError(f"unexpected GITHUB_WORKFLOW_REF {workflow_ref!r} for {repository}")
    return path[len(prefix):]


def is_trusted_run(run: dict, origin: Origin, current_run_id: int | None = None) -> bool:
    head_repository = run.get("head_repository") or {}
    repository = run.get("repository") or {}
    return (
        run.get("id") != current_run_id
        and run.get("status") == "completed"
        and run.get("event") in TRUSTED_EVENTS
        and run.get("head_branch") == origin.default_branch
        and run.get("workflow_id") == origin.workflow_id
        and run.get("path") == origin.workflow_path
        and repository.get("id") == origin.repository_id
        and head_repository.get("id") == origin.repository_id
    )


def is_trusted_artifact(artifact: dict, name: str, run: dict, origin: Origin) -> bool:
    produced_by = artifact.get("workflow_run") or {}
    return (
        artifact.get("name") == name
        and not artifact.get("expired", True)
        and produced_by.get("id") == run.get("id")
        and produced_by.get("repository_id") == origin.repository_id
        and produced_by.get("head_repository_id") == origin.repository_id
        and produced_by.get("head_branch") == origin.default_branch
    )


def select_artifact(
    runs: Iterable[dict],
    list_artifacts: Callable[[int], list[dict]],
    name: str,
    origin: Origin,
    current_run_id: int | None = None,
) -> dict | None:
    """Return the named artifact of the newest trusted run, if any.

    `runs` must be ordered newest first; `list_artifacts` returns the artifacts
    one run uploaded.
    """
    checked = 0
    for run in runs:
        if not is_trusted_run(run, origin, current_run_id):
            continue
        for artifact in list_artifacts(run["id"]):
            if is_trusted_artifact(artifact, name, run, origin):
                return artifact
        checked += 1
        if checked >= MAX_RUNS:
            break
    return None


def check_archive(archive: zipfile.ZipFile, limits: Limits) -> list[zipfile.ZipInfo]:
    """Return the entries to extract, or raise if the archive is not acceptable."""
    entries = archive.infolist()
    seen: set[str] = set()
    total = 0
    for info in entries:
        name = info.filename
        if not NAME_RE.fullmatch(name):
            raise UnsafeArchive(f"entry {name!r} is not a plain file name")
        mode = info.external_attr >> 16
        if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
            kind = "a symlink" if stat.S_ISLNK(mode) else "not a regular file"
            raise UnsafeArchive(f"entry {name!r} is {kind}")
        if info.flag_bits & 0x1:
            raise UnsafeArchive(f"entry {name!r} is encrypted")
        if name in seen:
            raise UnsafeArchive(f"entry {name!r} appears twice")
        seen.add(name)
        if info.file_size > limits.max_file_bytes:
            raise ArchiveTooLarge(f"entry {name!r} is {info.file_size} bytes, over {limits.max_file_bytes}")
        total += info.file_size
    if len(entries) > limits.max_files:
        raise ArchiveTooLarge(f"{len(entries)} entries, over {limits.max_files}")
    if total > limits.max_total_bytes:
        raise ArchiveTooLarge(f"{total} bytes uncompressed, over {limits.max_total_bytes}")
    return entries


def extract(zip_path: Path, dest: Path, limits: Limits, scratch: Path) -> int:
    """Extract the checked archive into `dest`; return the number of files added."""
    if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
        raise UnsafeArchive(f"destination {dest} is not a directory")
    with zipfile.ZipFile(zip_path) as archive:
        entries = check_archive(archive, limits)
        with tempfile.TemporaryDirectory(prefix="fuzz-corpus-", dir=scratch) as tmp:
            staged = Path(tmp)
            total = 0
            for info in entries:
                # The declared sizes were checked; the stream is capped too, so
                # an entry that inflates past its header cannot fill the disk.
                with archive.open(info) as src, open(staged / info.filename, "xb") as out:
                    written = 0
                    while chunk := src.read(CHUNK):
                        written += len(chunk)
                        total += len(chunk)
                        if written > limits.max_file_bytes or total > limits.max_total_bytes:
                            raise ArchiveTooLarge(f"entry {info.filename!r} inflates past the caps")
                        out.write(chunk)
            dest.mkdir(parents=True, exist_ok=True)
            added = 0
            for info in entries:
                target = dest / info.filename
                if os.path.lexists(target):
                    continue
                shutil.move(staged / info.filename, target)
                added += 1
    return added


class GhError(RuntimeError):
    """A `gh api` call failed; `transient` when a retry may succeed."""

    def __init__(self, endpoint: str, returncode: int, stderr: str):
        super().__init__(f"gh api {endpoint} exited {returncode}: {stderr.strip()}")
        self.transient = is_transient(stderr)


def is_transient(stderr: str) -> bool:
    """A server error, rate limit, or failure without an HTTP status (a dropped connection)."""
    status = re.search(r"HTTP (\d{3})\b", stderr)
    return status is None or status.group(1).startswith("5") or status.group(1) == "429"


def with_retries(call: Callable[[], object], sleep: Callable[[float], None] = time.sleep):
    """Return `call()`, calling it again after a transient `GhError`."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return call()
        except GhError as error:
            if not error.transient or attempt == ATTEMPTS:
                raise
            delay = BACKOFF_SECONDS * 2 ** (attempt - 1)
            print(f"{error}; retrying in {delay}s.")
            sleep(delay)
    raise AssertionError("unreachable")


def gh_json(endpoint: str, sleep: Callable[[float], None] = time.sleep) -> dict:
    def call() -> dict:
        result = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True)
        if result.returncode != 0:
            raise GhError(endpoint, result.returncode, result.stderr)
        return json.loads(result.stdout)

    return with_retries(call, sleep)


def download(endpoint: str, out_path: Path, max_bytes: int, sleep: Callable[[float], None] = time.sleep) -> str:
    """Stream an API download to `out_path` under a size cap; return its sha256."""

    def call() -> str:
        out_path.unlink(missing_ok=True)
        digest = hashlib.sha256()
        written = 0
        with (
            tempfile.TemporaryFile() as err,
            subprocess.Popen(["gh", "api", endpoint], stdout=subprocess.PIPE, stderr=err) as proc,
            open(out_path, "xb") as out,
        ):
            assert proc.stdout is not None
            while chunk := proc.stdout.read(CHUNK):
                written += len(chunk)
                if written > max_bytes:
                    proc.kill()
                    raise ArchiveTooLarge(f"download exceeds {max_bytes} bytes")
                digest.update(chunk)
                out.write(chunk)
            proc.wait()
            err.seek(0)
            stderr = err.read().decode(errors="replace")
        if proc.returncode != 0:
            raise GhError(endpoint, proc.returncode, stderr)
        return digest.hexdigest()

    return with_retries(call, sleep)


def find_artifact(name: str, repository: str, origin_env: dict[str, str]) -> dict | None:
    repo = gh_json(f"repos/{repository}")
    repository_id = int(repo["id"])
    expected_id = origin_env.get("GITHUB_REPOSITORY_ID")
    if expected_id and int(expected_id) != repository_id:
        raise RuntimeError(f"repository id {repository_id} does not match GITHUB_REPOSITORY_ID {expected_id}")
    path = workflow_path(origin_env["GITHUB_WORKFLOW_REF"], repository)
    workflow = gh_json(f"repos/{repository}/actions/workflows/{Path(path).name}")
    if workflow.get("path") != path:
        raise RuntimeError(f"workflow {workflow.get('path')!r} is not {path!r}")
    origin = Origin(
        repository_id=repository_id,
        default_branch=repo["default_branch"],
        workflow_id=int(workflow["id"]),
        workflow_path=path,
    )
    runs = gh_json(
        f"repos/{repository}/actions/workflows/{origin.workflow_id}/runs"
        f"?branch={origin.default_branch}&status=completed&exclude_pull_requests=true&per_page=100"
    )["workflow_runs"]
    current = origin_env.get("GITHUB_RUN_ID")

    def list_artifacts(run_id: int) -> list[dict]:
        return gh_json(f"repos/{repository}/actions/runs/{run_id}/artifacts?name={name}&per_page=100")["artifacts"]

    return select_artifact(runs, list_artifacts, name, origin, int(current) if current else None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True, help="fuzz target name")
    parser.add_argument("--dest", required=True, type=Path, help="corpus directory to fill")
    parser.add_argument("--zip", type=Path, help="extract this local archive instead of looking one up")
    parser.add_argument("--scratch", type=Path, default=Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())))
    args = parser.parse_args(argv)
    limits = Limits()
    name = f"fuzz-corpus-{args.target}"

    try:
        if args.zip:
            zip_path = args.zip
        else:
            artifact = find_artifact(name, os.environ["GITHUB_REPOSITORY"], dict(os.environ))
            if artifact is None:
                print(f"No {name} artifact from a trusted run; starting from the committed inputs.")
                return 0
            run = artifact["workflow_run"]
            print(f"Restoring {name} (artifact {artifact['id']}) from run {run['id']} at {run['head_sha']}.")
            if artifact.get("size_in_bytes", 0) > limits.max_total_bytes:
                raise ArchiveTooLarge(f"artifact is {artifact['size_in_bytes']} bytes")
            zip_path = args.scratch / f"{name}.zip"
            zip_path.unlink(missing_ok=True)
            sha256 = download(f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/artifacts/{artifact['id']}/zip", zip_path, limits.max_total_bytes)
            expected = artifact.get("digest", "")
            if expected != f"sha256:{sha256}":
                raise UnsafeArchive(f"downloaded archive sha256:{sha256} does not match the artifact digest {expected!r}")
        added = extract(zip_path, args.dest, limits, args.scratch)
    except ArchiveTooLarge as error:
        print(f"::warning::Not restoring {name}: {error}. Starting from the committed inputs.")
        return 0
    except (UnsafeArchive, zipfile.BadZipFile) as error:
        print(f"::error::Rejected {name}: {error}")
        return 1
    except RuntimeError as error:
        print(f"::error::Could not look up {name}: {error}")
        return 1
    print(f"Restored {added} corpus files into {args.dest}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
