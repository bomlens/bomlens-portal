# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
What ``task_runs`` holds after a real worker and a real beat have run.

The handlers are called by hand in ``tests/unit/tasks/test_log_context.py``.
Which signal fires, with which state and in which process, is Celery's to
decide, and ``.apply()`` or a bare tracer decides differently. So every way a
run can end is produced here with a prefork worker, a Redis broker and
PostgreSQL, and read back from the table.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis
import sqlalchemy as sa
from celery import Celery

from core.config import database_url_sync
from models.task_run import TaskRun
from services import beat_signal, beat_state
from tests._celery_worker import celery_command
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
QUEUE = "test.task-run-probe"
_TIMEOUT_SECONDS = 90.0
_COLUMNS = TaskRun.__table__.columns


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


class Probe:
    """One set of broker keys, and the processes started on it."""

    def __init__(self, url: str, tmp_path: Path) -> None:
        self.prefix = f"task-run-probe:{uuid.uuid4().hex}:"
        self.tmp_path = tmp_path
        self.redis: Any = redis.Redis.from_url(url, decode_responses=True)
        self.engine = sa.create_engine(database_url_sync())
        self.sender = Celery("task-run-probe-sender", broker=url, set_as_current=False)
        self.sender.conf.broker_transport_options = {"global_keyprefix": self.prefix}
        self.logs: list[Path] = []

    @contextmanager
    def process(self, *args: str, visibility: int = 600) -> Iterator[subprocess.Popen[bytes]]:
        log = self.tmp_path / f"{args[0]}-{len(self.logs)}.log"
        self.logs.append(log)
        env = {
            **os.environ,
            "TASK_RUN_PROBE_PREFIX": self.prefix,
            "TASK_RUN_PROBE_VISIBILITY": str(visibility),
            "PYTHONUNBUFFERED": "1",
        }
        env.pop("DOCKER_HOST", None)
        with log.open("w") as out:
            proc = subprocess.Popen(
                celery_command("-A", "tests.integration._task_run_probe_app:celery_app", *args),
                cwd=BACKEND_ROOT,
                env=env,
                stdout=out,
                stderr=subprocess.STDOUT,
                # Its own group, so that killing it takes its pool along and
                # nothing else.
                start_new_session=True,
            )
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    pass
            kill_group(proc)

    @contextmanager
    def worker(self, *, visibility: int = 600) -> Iterator[subprocess.Popen[bytes]]:
        args = ["worker", "--loglevel=info", "--concurrency=2", "--pool=prefork"]
        args += ["--without-mingle", "--without-gossip", "-Q", QUEUE]
        with self.process(*args, visibility=visibility) as proc:
            log = self.logs[-1]
            self.wait("the worker", lambda: " ready." in log.read_text())
            yield proc

    def wait(self, what: str, ready: Callable[[], Any]) -> Any:
        deadline = time.monotonic() + _TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            value = ready()
            if value:
                return value
            time.sleep(0.2)
        tails = "\n".join(log.read_text()[-3000:] for log in self.logs)
        pytest.fail(f"timed out waiting for {what}\n{tails}")

    def send(self, name: str, *args: Any, **options: Any) -> str:
        task_id = uuid.uuid4().hex
        self.sender.send_task(
            f"tests.run.{name}", args=args, task_id=task_id, queue=QUEUE, **options
        )
        return task_id

    def rows(self, where: Any) -> list[Any]:
        statement = sa.select(*_COLUMNS).where(where).order_by(_COLUMNS.started_at)
        with self.engine.connect() as conn:
            return list(conn.execute(statement))

    def runs(self, task_id: str, *, closed: int) -> list[Any]:
        """The rows of ``task_id``, once ``closed`` of them have an outcome."""

        def ready() -> list[Any]:
            found = self.rows(_COLUMNS.celery_task_id == task_id)
            return found if sum(r.outcome is not None for r in found) >= closed else []

        return list(self.wait(f"{closed} closed rows of {task_id}", ready))

    def pids(self, task_id: str, count: int) -> list[int]:
        key = f"{self.prefix}note:pid:{task_id}"
        self.wait(f"delivery {count} of {task_id}", lambda: self.redis.llen(key) >= count)
        return [int(pid) for pid in self.redis.lrange(key, 0, -1)]


def kill_group(proc: subprocess.Popen[bytes]) -> None:
    """SIGKILL for the process and its pool; they are this test's own group."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def _probe(tmp_path: Path) -> Iterator[Probe]:
    url = os.getenv("REDIS_URL")
    if not url:
        pytest.skip("REDIS_URL not set: skip real-worker task run tests")
    probe = Probe(url, tmp_path)
    try:
        yield probe
    finally:
        keys = list(probe.redis.scan_iter(f"{probe.prefix}*"))
        if keys:
            probe.redis.delete(*keys)
        with probe.engine.begin() as conn:
            conn.execute(sa.delete(TaskRun).where(_COLUMNS.task_name.like("tests.run.%")))
        probe.redis.close()
        probe.sender.close()
        probe.engine.dispose()


@pytest.fixture
def probe(tmp_path: Path) -> Iterator[Probe]:
    yield from _probe(tmp_path)


@pytest.fixture(scope="module")
def shared(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Probe]:
    """One worker for the runs that end without anything being killed."""
    for probe in _probe(tmp_path_factory.mktemp("task-run-worker")):
        with probe.worker():
            yield probe


# --- how a run ends ---------------------------------------------------------


def test_a_failure_is_closed_with_its_cause(shared: Probe) -> None:
    (row,) = shared.runs(shared.send("fail", "marker-in-a-message"), closed=1)

    assert row.outcome == "failed"
    # The type and the place, not the text of a type nobody has reviewed.
    assert row.error.startswith("ValueError (tests/integration/_task_run_probe_app.py:")
    assert row.schedule_name is None


def test_a_retry_that_works_out_is_not_a_failure(shared: Probe) -> None:
    task_id = shared.send("second_time")
    first, second = shared.runs(task_id, closed=2)

    assert (first.attempt, first.outcome) == (1, "retrying")
    assert first.error.startswith("ValueError")
    assert (second.attempt, second.outcome, second.error) == (2, "succeeded", None)


def test_the_last_attempt_is_the_failure(shared: Probe) -> None:
    first, second = shared.runs(shared.send("deliver", "SMTP 451"), closed=2)

    assert (first.attempt, first.outcome) == (1, "retrying")
    assert (second.attempt, second.outcome) == (2, "failed")
    for row in (first, second):
        assert row.error.startswith("NotificationDeliveryError: SMTP 451 (")
        assert " <- ConnectionRefusedError: [Errno 111] Connection refused (" in row.error


@pytest.mark.parametrize(
    ("task", "outcome", "reason", "error"),
    [
        ("ignore", "skipped", "ignored", None),
        ("reject", "failed", None, "Reject"),
    ],
)
def test_the_other_ways_a_body_can_end(
    shared: Probe, task: str, outcome: str, reason: str | None, error: str | None
) -> None:
    row = shared.runs(shared.send(task), closed=1)[0]

    assert (row.outcome, row.skipped_reason) == (outcome, reason)
    assert (row.error or "").split(" ")[0] == (error or "")


def test_the_hard_time_limit_closes_the_row(shared: Probe) -> None:
    # The child is killed and the message acknowledged: no handler runs in
    # the child, and no later delivery would close the row.
    (row,) = shared.runs(shared.send("stubborn", soft_time_limit=1, time_limit=2), closed=1)

    assert row.outcome == "failed"
    assert row.error.startswith("TimeLimitExceeded: ")
    assert row.finished_at - row.started_at < timedelta(seconds=30)


def test_a_cancelled_run_is_interrupted(shared: Probe) -> None:
    task_id = shared.send("hang", 60)
    shared.pids(task_id, 1)
    shared.sender.control.revoke(task_id, terminate=True, signal="SIGTERM")

    (row,) = shared.runs(task_id, closed=1)
    assert row.outcome == "interrupted"
    assert row.result == {"detail_code": "task_run.cancelled"}


SECRET = "S3cretMarker0123456789abcdefghijk"
SHAPES = {
    "url": f"GET https://user:{SECRET}@feed.example/all.json",
    "url_token": f"clone https://{SECRET}@git.example/r.git",
    "option": f"ran tool --password {SECRET} --out x",
    "option_equals": f"ran tool --token={SECRET} --out x",
    "option_list": f"ran ['tool', '--api-key', '{SECRET}']",
    "bearer": f"sent Authorization: Bearer {SECRET}",
    "basic": f"sent Authorization: Basic {SECRET}",
    "key_value": f"password={SECRET} host=db",
    "env": f"GITHUB_TOKEN={SECRET}",
    "json": f'{{"client_secret": "{SECRET}"}}',
    "portal_key": f"key tos_abcdefgh_{SECRET}",
    "second_line": f"first line\nCookie: session={SECRET}\nlast line",
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_no_column_holds_a_credential(shared: Probe, shape: str) -> None:
    """``deliver`` puts the text in a type whose message is stored, and in the
    ``OSError`` that caused it, on a retried and on a failed attempt."""
    rows = shared.runs(shared.send("deliver", SHAPES[shape]), closed=2)

    assert [row.outcome for row in rows] == ["retrying", "failed"]
    for row in rows:
        # The message was stored, so the filter is what this test looks at.
        assert row.error.startswith("NotificationDeliveryError: ")
        assert SECRET not in repr(tuple(row))


# --- a message delivered twice ----------------------------------------------


def test_a_killed_child_is_interrupted_and_the_next_run_has_its_own_result(
    shared: Probe,
) -> None:
    task_id = shared.send("hang", 60)
    os.kill(shared.pids(task_id, 1)[0], signal.SIGKILL)

    first, second = shared.runs(task_id, closed=2)
    assert (first.attempt, second.attempt) == (1, 1)
    assert first.outcome == "interrupted"
    assert first.result == {"detail_code": "task_run.redelivered"}
    # When the portal learned it, which is when the second delivery began.
    assert abs(first.finished_at - second.started_at) < timedelta(seconds=5)
    assert (second.outcome, second.result) == ("succeeded", {"detail_code": "probe.delivery_2"})


def test_a_body_that_exits_its_process_is_interrupted(probe: Probe) -> None:
    # Celery puts such a message back every time, so this worker is its own.
    with probe.worker() as proc:
        row = probe.runs(probe.send("exit"), closed=1)[0]
        kill_group(proc)
    assert (row.outcome, row.error) == ("interrupted", None)


def test_a_killed_worker_leaves_an_open_row_until_the_message_comes_back(probe: Probe) -> None:
    with probe.worker(visibility=5) as proc:
        task_id = probe.send("hang", 60)
        probe.pids(task_id, 1)
        kill_group(proc)

    (row,) = probe.rows(_COLUMNS.celery_task_id == task_id)
    assert (row.outcome, row.finished_at) == (None, None)
    # The broker looks for overdue messages when a worker starts, and then
    # only every minute or two.
    time.sleep(6)

    with probe.worker(visibility=5):
        first, second = probe.runs(task_id, closed=2)
    assert first.outcome == "interrupted"
    assert (second.outcome, second.result) == ("succeeded", {"detail_code": "probe.delivery_2"})


def test_two_live_deliveries_each_close_their_own_row(probe: Probe) -> None:
    """The first run outlives the visibility timeout and is still at work when
    the second one starts and ends."""
    with probe.worker(visibility=3):
        task_id = probe.send("hang", 40)
        probe.pids(task_id, 1)
        time.sleep(4)
        # A second worker finds the message overdue when it starts.
        with probe.worker(visibility=3):
            first, second = probe.runs(task_id, closed=2)
        assert first.outcome == "interrupted"
        assert second.result == {"detail_code": "probe.delivery_2"}

        def corrected() -> list[Any]:
            found = probe.rows(_COLUMNS.celery_task_id == task_id)
            return found if found[0].outcome != "interrupted" else []

        after = probe.wait("the first run to report its own end", corrected)

    assert after[0].id == first.id
    assert (after[0].outcome, after[0].result) == ("succeeded", {"detail_code": "probe.delivery_1"})
    assert after[0].finished_at > second.finished_at
    # The first run's end changed nothing in the second run's row.
    assert next(r for r in after if r.id == second.id) == second


def test_a_message_that_expired_before_coming_back_closes_the_old_row(probe: Probe) -> None:
    with probe.worker(visibility=5) as proc:
        task_id = probe.send("hang", 60, expires=datetime.now(UTC) + timedelta(seconds=8))
        probe.pids(task_id, 1)
        kill_group(proc)
    time.sleep(8)

    with probe.worker(visibility=5):
        (row,) = probe.runs(task_id, closed=1)
    assert row.outcome == "interrupted"
    assert row.result == {"detail_code": "task_run.expired"}


# --- beat -------------------------------------------------------------------


def test_beat_names_its_runs_and_notes_its_publishing(probe: Probe) -> None:
    probe.redis.delete(beat_signal.REDIS_KEY)
    started = datetime.now(UTC)
    beat_args = ("beat", "--loglevel=info", "-s", str(probe.tmp_path / "beat-schedule"))
    ours = _COLUMNS.task_name.like("tests.run.%") & (_COLUMNS.started_at >= started)
    try:
        with probe.process(*beat_args) as beat:
            # No worker runs: the note moves on and no row appears.
            noted = probe.wait("beat's note", beat_signal.last_beat_publish)
            assert noted >= started
            probe.wait("a later note", lambda: (beat_signal.last_beat_publish() or noted) > noted)
            assert probe.rows(ours) == []

            kill_group(beat)
            stopped = beat_signal.last_beat_publish()

        with probe.worker():
            # A run by hand, and a retry published by the worker.
            by_hand = probe.send("ok")
            assert probe.runs(by_hand, closed=1)[0].schedule_name is None
            retried = probe.wait(
                "the second attempt of a scheduled run",
                lambda: [
                    r for r in probe.rows(ours) if r.attempt == 2 and r.outcome == "succeeded"
                ],
            )[0]
            child = probe.runs(f"{retried.celery_task_id}-child", closed=1)[0]
            names = {r.schedule_name for r in probe.rows(ours)}
        assert retried.schedule_name == "probe-retry"
        assert child.schedule_name is None
        assert {"probe-one", "probe-two"} <= names
        # Nothing the worker published counts as beat's.
        assert beat_signal.last_beat_publish() == stopped
    finally:
        probe.redis.delete(
            beat_signal.REDIS_KEY,
            beat_state.STARTED_KEY,
            beat_state.PUBLISHED_KEY,
            beat_state.ANCHORS_KEY,
        )
