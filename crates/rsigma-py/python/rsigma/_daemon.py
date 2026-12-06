"""Run the rsigma daemon in this process."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any, Self

from ._rsigma import DaemonError, _DaemonCore

# CLI exit codes carried by DaemonError.code.
_USAGE_ERROR = 3
_RUNTIME_ERROR = 4


def _error(code: int, message: str) -> DaemonError:
    error = DaemonError(message)
    error.code = code
    return error


def _decode(lines: list[bytes]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in lines]


def _encode(event: Any) -> str | bytes:
    if isinstance(event, (str, bytes)):
        return event
    return json.dumps(event, separators=(",", ":"), allow_nan=False)


class Daemon:
    def __init__(
        self,
        args: list[str] | None = None,
        *,
        config: str | os.PathLike[str] | None = None,
        on_results: Callable[[list[dict[str, Any]]], None] | None = None,
        batch_size: int = 1000,
        flush_interval: float = 0.5,
        input_queue: int = 10000,
        output_queue: int = 10000,
    ) -> None:
        self._args = list(args or [])
        if config is not None:
            self._args += ["--config", os.fspath(config)]
        self._core = _DaemonCore()
        self._on_results = on_results
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._input_queue = input_queue
        self._output_queue = output_queue
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._callback_error: BaseException | None = None
        self._leftover: list[dict[str, Any]] = []

    def start(self) -> None:
        if self._core.running():
            raise _error(_USAGE_ERROR, "the daemon is already running")
        self._callback_error = None
        self._leftover = []
        self._core.start(self._args, self._input_queue, self._output_queue)
        if self._on_results is not None:
            self._stopping = threading.Event()
            self._thread = threading.Thread(
                target=self._dispatch, name="rsigma-results", daemon=True
            )
            self._thread.start()

    def push(self, event: Any, *, event_id: str | None = None) -> None:
        self._raise_callback_failure()
        self._core.push(_encode(event), event_id)

    def push_many(self, events: Any) -> None:
        self._raise_callback_failure()
        self._core.push_many([_encode(event) for event in events])

    def results(self, timeout: float | None = None) -> list[dict[str, Any]]:
        if self._on_results is not None:
            raise RuntimeError("results() is unavailable when on_results is set")
        if self._leftover:
            items, self._leftover = self._leftover, []
            return items
        return _decode(self._core.recv(timeout))

    def reload(self) -> None:
        self._core.reload()

    def stop(self, timeout: float = 30.0) -> None:
        if self._thread is not None:
            self._stopping.set()
            self._thread.join()
            self._thread = None
        lines, code, message = self._core.stop(timeout)
        items = _decode(lines)
        if self._on_results is None:
            self._leftover += items
        else:
            for start in range(0, len(items), self._batch_size):
                if not self._deliver(items[start : start + self._batch_size]):
                    break
        if self._callback_error is not None:
            error = self._callback_error
            self._callback_error = None
            raise _error(
                _RUNTIME_ERROR, f"the on_results callback failed: {error}"
            ) from error
        if code is not None:
            raise _error(code, message or "the daemon failed")

    @property
    def running(self) -> bool:
        return self._core.running()

    @property
    def api_url(self) -> str | None:
        addr = self._core.api_addr()
        return f"http://{addr}" if addr else None

    def health(self) -> dict[str, Any]:
        if self.api_url is None:
            raise _error(_USAGE_ERROR, "the daemon serves no API; pass --api-addr")
        with urllib.request.urlopen(f"{self.api_url}/healthz", timeout=5) as response:
            health: dict[str, Any] = json.loads(response.read())
        return health

    def _raise_callback_failure(self) -> None:
        error = self._callback_error
        if error is not None:
            raise _error(
                _RUNTIME_ERROR, f"the on_results callback failed: {error}"
            ) from error

    def _dispatch(self) -> None:
        batch: list[dict[str, Any]] = []
        first_at: float | None = None
        while not self._stopping.is_set():
            try:
                lines = self._core.recv(self._flush_interval)
            except DaemonError:
                # The daemon exited with a failure, which stop() reports.
                break
            if self._callback_error is not None:
                # Delivery stopped; keep draining so the daemon never blocks
                # on a full result queue.
                continue
            for item in _decode(lines):
                batch.append(item)
                if first_at is None:
                    first_at = time.monotonic()
            while len(batch) >= self._batch_size:
                chunk, batch = batch[: self._batch_size], batch[self._batch_size :]
                self._deliver(chunk)
                first_at = time.monotonic() if batch else None
            due = (
                first_at is not None
                and time.monotonic() - first_at >= self._flush_interval
            )
            if batch and (due or not lines):
                self._deliver(batch)
                batch = []
                first_at = None
        if batch:
            self._deliver(batch)

    def _deliver(self, batch: list[dict[str, Any]]) -> bool:
        if self._callback_error is not None or self._on_results is None:
            return False
        try:
            self._on_results(batch)
        except BaseException as error:  # noqa: BLE001
            self._callback_error = error
            return False
        return True

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
