import math
import subprocess
import sys
import threading
import time

import pytest

import rsigma

pytestmark = pytest.mark.skipif(
    "daemon" not in rsigma.__features__, reason="daemon feature is off"
)

RULE = "title: Whoami\nid: whoami\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        CommandLine|contains: whoami\n    condition: selection\n"
EVENT = {
    "CommandLine": "cmd /c whoami",
    "product": "windows",
    "category": "process_creation",
}


def rule_file(tmp_path):
    path = tmp_path / "rules.yml"
    path.write_text(RULE)
    return str(path)


def wait_until(check, limit=10.0):
    deadline = time.monotonic() + limit
    while not check():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.02)


def test_daemon_results_polling(tmp_path):
    with rsigma.Daemon(["--rules", rule_file(tmp_path)]) as daemon:
        daemon.push(EVENT)
        results = daemon.results(timeout=5)
        assert results and results[0]["rule_title"] == "Whoami"


def test_daemon_on_results_batches(tmp_path):
    delivered = []
    with rsigma.Daemon(
        ["--rules", rule_file(tmp_path)], on_results=delivered.append, batch_size=100
    ) as daemon:
        for _ in range(500):
            daemon.push(EVENT)
        wait_until(lambda: sum(len(batch) for batch in delivered) >= 500)
    assert sum(len(batch) for batch in delivered) == 500
    assert all(len(batch) <= 100 for batch in delivered)


def test_daemon_flush_interval_delivers_partial_batch(tmp_path):
    delivered = []
    with rsigma.Daemon(
        ["--rules", rule_file(tmp_path)],
        on_results=delivered.append,
        batch_size=100,
        flush_interval=0.2,
    ) as daemon:
        daemon.push(EVENT)
        wait_until(lambda: bool(delivered), limit=5)
    assert len(delivered[0]) == 1


def test_daemon_callback_error_raised_on_stop(tmp_path):
    def fail(_):
        raise ValueError("boom")

    daemon = rsigma.Daemon(
        ["--rules", rule_file(tmp_path)], on_results=fail, flush_interval=0.05
    )
    daemon.start()
    daemon.push(EVENT)
    wait_until(lambda: daemon._callback_error is not None, limit=5)
    with pytest.raises(rsigma.DaemonError) as caught:
        daemon.push(EVENT)
    assert caught.value.code == 4
    with pytest.raises(rsigma.DaemonError) as caught:
        daemon.stop(timeout=10)
    assert caught.value.code == 4
    assert str(caught.value) == "the on_results callback failed: boom"
    assert isinstance(caught.value.__cause__, ValueError)


def test_daemon_results_with_callback_raises(tmp_path):
    daemon = rsigma.Daemon(
        ["--rules", rule_file(tmp_path)], on_results=lambda batch: None
    )
    daemon.start()
    with pytest.raises(RuntimeError):
        daemon.results()
    daemon.stop(timeout=10)


def test_daemon_event_ids_in_refs(tmp_path):
    path = tmp_path / "rules.yml"
    path.write_text(
        "title: Login\nid: login\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 4625\n    condition: selection\n---\ntitle: Many\nid: many\ncorrelation:\n    type: event_count\n    rules: [login]\n    group-by: [User]\n    timespan: 5m\n    condition:\n        gte: 2\n"
    )
    event = {"EventID": 4625, "User": "alice", "product": "windows", "id": "theirs"}
    with rsigma.Daemon(
        ["--rules", str(path), "--correlation-event-mode", "refs"]
    ) as daemon:
        daemon.push(event, event_id="h1")
        daemon.push(event, event_id="h2")
        results = daemon.results(timeout=5)
        correlation = next(item for item in results if item["rule_title"] == "Many")
        assert [ref["id"] for ref in correlation["event_refs"]] == ["h1", "h2"]


def test_daemon_reload(tmp_path):
    path = tmp_path / "rules.yml"
    path.write_text(RULE)
    with rsigma.Daemon(["--rules", str(path)]) as daemon:
        path.write_text(
            RULE
            + "---\ntitle: Second\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 2\n    condition: selection\n"
        )
        daemon.reload()

        def second_fires():
            daemon.push({"EventID": 2, "product": "windows"})
            return any(
                item["rule_title"] == "Second" for item in daemon.results(timeout=0.2)
            )

        wait_until(second_fires)


def test_daemon_health_and_api_url(tmp_path):
    with rsigma.Daemon(
        ["--rules", rule_file(tmp_path), "--api-addr", "127.0.0.1:0"]
    ) as daemon:
        assert daemon.api_url and daemon.api_url.startswith("http://127.0.0.1:")
        health = daemon.health()
        assert health["status"] == "ok"


def test_daemon_has_no_api_without_api_addr(tmp_path):
    with rsigma.Daemon(["--rules", rule_file(tmp_path)]) as daemon:
        assert daemon.api_url is None
        with pytest.raises(rsigma.DaemonError) as caught:
            daemon.health()
        assert caught.value.code == 3


@pytest.mark.cli
def test_daemon_bad_args_raise_daemon_error(tmp_path, rsigma_bin):
    args = ["--rules", str(tmp_path / "missing.yml"), "--api-addr", "127.0.0.1:0"]
    cli = subprocess.run(
        [str(rsigma_bin), "engine", "daemon", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    with pytest.raises(rsigma.DaemonError) as caught:
        rsigma.Daemon(args).start()
    assert caught.value.code == cli.returncode == 2


def test_daemon_context_manager_stops(tmp_path):
    with rsigma.Daemon(["--rules", rule_file(tmp_path)]) as daemon:
        assert daemon.running
    assert not daemon.running


def test_daemon_restart_in_one_process(tmp_path):
    args = ["--rules", rule_file(tmp_path)]
    first = rsigma.Daemon(args)
    first.start()
    first.stop(timeout=10)
    second = rsigma.Daemon(args)
    second.start()
    second.stop(timeout=10)


def test_daemon_object_restarts_with_callback(tmp_path):
    delivered = []
    daemon = rsigma.Daemon(
        ["--rules", rule_file(tmp_path)],
        on_results=delivered.append,
        flush_interval=0.05,
    )
    for run in (1, 2):
        daemon.start()
        daemon.push(EVENT)
        wait_until(lambda run=run: len(delivered) >= run, limit=5)
        daemon.stop(timeout=10)
    assert sum(len(batch) for batch in delivered) == 2


def test_daemon_start_while_running_raises(tmp_path):
    with rsigma.Daemon(["--rules", rule_file(tmp_path)]) as daemon:
        with pytest.raises(rsigma.DaemonError) as caught:
            daemon.start()
        assert caught.value.code == 3
        assert daemon.running


def test_daemon_stop_delivers_remaining_results(tmp_path):
    delivered = []
    daemon = rsigma.Daemon(
        ["--rules", rule_file(tmp_path)],
        on_results=delivered.append,
        batch_size=10_000,
        flush_interval=60,
    )
    daemon.start()
    for _ in range(300):
        daemon.push(EVENT)
    daemon.stop(timeout=10)
    assert sum(len(batch) for batch in delivered) == 300


def test_daemon_stop_keeps_unread_results_for_polling(tmp_path):
    daemon = rsigma.Daemon(["--rules", rule_file(tmp_path)])
    daemon.start()
    for _ in range(50):
        daemon.push(EVENT)
    daemon.stop(timeout=10)
    assert len(daemon.results()) == 50


def test_daemon_push_does_not_deadlock_on_full_queues(tmp_path):
    delivered = []

    def slow(batch):
        time.sleep(0.01)
        delivered.append(batch)

    daemon = rsigma.Daemon(
        ["--rules", rule_file(tmp_path)],
        on_results=slow,
        batch_size=5,
        flush_interval=0.05,
        input_queue=1,
        output_queue=1,
    )
    daemon.start()
    producer = threading.Thread(target=lambda: [daemon.push(EVENT) for _ in range(300)])
    producer.start()
    producer.join(timeout=60)
    assert not producer.is_alive(), "push deadlocked"
    stopper = threading.Thread(target=daemon.stop, kwargs={"timeout": 30})
    stopper.start()
    stopper.join(timeout=60)
    assert not stopper.is_alive(), "stop deadlocked"
    assert sum(len(batch) for batch in delivered) == 300


def test_daemon_push_many(tmp_path):
    with rsigma.Daemon(["--rules", rule_file(tmp_path)]) as daemon:
        daemon.push_many([EVENT, EVENT, b'{"CommandLine":"whoami"}'])
        results = []
        wait_until(lambda: len(results.__iadd__(daemon.results(timeout=0.2))) >= 3)
        assert len(results) == 3


def test_daemon_push_rejects_nan(tmp_path):
    with (
        rsigma.Daemon(["--rules", rule_file(tmp_path)]) as daemon,
        pytest.raises(ValueError),
    ):
        daemon.push({"CommandLine": "whoami", "score": math.nan})


def test_daemon_that_exits_on_its_own_raises_on_push(tmp_path):
    script = f"""
import time
import rsigma

daemon = rsigma.Daemon(["--rules", {rule_file(tmp_path)!r}, "--input", "stdin"])
daemon.start()
deadline = time.monotonic() + 10
while daemon.running and time.monotonic() < deadline:
    time.sleep(0.02)
assert not daemon.running, "the daemon kept running after end of input"
try:
    daemon.push({{"CommandLine": "whoami"}})
except rsigma.DaemonError as error:
    print(error.code)
daemon.stop(timeout=10)
"""
    child = subprocess.run(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert child.returncode == 0, child.stderr
    assert child.stdout.strip() == "4"


@pytest.mark.skipif(sys.platform == "win32", reason="SIGHUP is POSIX")
def test_daemon_leaves_sighup_to_the_host(tmp_path):
    script = f"""
import os
import signal
import time
import rsigma

with rsigma.Daemon(["--rules", {rule_file(tmp_path)!r}]):
    os.kill(os.getpid(), signal.SIGHUP)
    time.sleep(2)
"""
    child = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, timeout=60, check=False
    )
    assert child.returncode == -1, "the host's SIGHUP disposition applies"


def _assert_releases_gil(call):
    """Give a waiting thread one chance to run inside the native call."""
    go = threading.Event()
    ran = threading.Event()

    def observe():
        go.wait()
        ran.set()

    observer = threading.Thread(target=observe)
    observer.start()
    interval = sys.getswitchinterval()
    try:
        # Prevent a periodic Python thread switch between waking the observer
        # and checking it. The binding must explicitly release the GIL.
        sys.setswitchinterval(60)
        go.set()
        call()
        assert ran.is_set(), f"{call.__name__} held the GIL"
    finally:
        sys.setswitchinterval(interval)
        go.set()
        observer.join()


def test_daemon_start_and_stop_release_the_gil(tmp_path):
    rule_count = 2000
    rules = tmp_path / "rules.yml"
    rules.write_text(
        "---\n".join(
            RULE.replace("id: whoami", f"id: whoami-{n}").replace(
                "Whoami", f"Whoami {n}"
            )
            for n in range(rule_count)
        )
    )
    # One matching event produces a result per rule. A single-slot queue keeps
    # the sink blocked until stop drains it, even on a fast runner.
    daemon = rsigma.Daemon(["--rules", str(rules)], output_queue=1)
    try:
        _assert_releases_gil(daemon.start)
        daemon.push(EVENT)
        first = daemon.results(timeout=10)
        assert 0 < len(first) < rule_count
        _assert_releases_gil(daemon.stop)
        assert len(first) + len(daemon.results()) == rule_count
    finally:
        if daemon.running:
            daemon.stop()


def test_daemon_config_file(tmp_path):
    path = rule_file(tmp_path)
    config = tmp_path / "rsigma.yaml"
    config.write_text(f"daemon:\n  rules: {path}\n")
    with rsigma.Daemon(config=str(config)) as daemon:
        assert daemon.running
        daemon.push(EVENT)
        results = daemon.results(timeout=5)
        assert results and results[0]["rule_title"] == "Whoami"
