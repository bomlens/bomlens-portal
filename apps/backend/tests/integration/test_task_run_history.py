# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A failed run followed by a successful one leaves both rows behind.

That sequence is the whole reason this table exists. A single-execution test
passes just as happily against a design that overwrites one row per task, and
overwriting is exactly what the sync-state tables already do, which is the
gap being closed. The retention sweep is checked here too, for the same
reason: a delete is not observable from unit tests over the recorder.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from models.task_run import TaskRun
from services import task_run_recorder as rec
from tests._db_required import migrate_to_head


def _sync_url() -> str:
    """The async URL rewritten for the sync driver the image actually ships.

    psycopg2, not psycopg: the requirements pin ``psycopg2-binary`` and the
    bare ``psycopg`` dialect resolves to a package that is not installed.
    """
    return os.environ["DATABASE_URL"].replace(
        "postgresql+asyncpg://", "postgresql+psycopg2://"
    )


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine(_sync_url(), future=True)
    factory = sessionmaker(bind=engine, future=True)
    with factory() as s:
        yield s
    engine.dispose()


@pytest.fixture
def task_id() -> str:
    """A Celery id no other test shares, so rows never collide."""
    return uuid.uuid4().hex[:32]


def _rows(session: Session, task_id: str) -> list[TaskRun]:
    session.expire_all()
    return list(
        session.scalars(
            select(TaskRun)
            .where(TaskRun.celery_task_id == task_id)
            .order_by(TaskRun.attempt)
        )
    )


def _start(task_id: str, attempt: int = 1) -> uuid.UUID:
    run_id = uuid.uuid4()
    rec.record_start(
        run_id=run_id,
        task_name="trustedoss.test_probe",
        celery_task_id=task_id,
        request_id=None,
        attempt=attempt,
    )
    return run_id


def test_a_failure_then_a_success_leaves_two_rows(
    session: Session, task_id: str
) -> None:
    """The sequence the design exists for.

    A counter would say "2 attempts, ended fine" and lose that the first one
    timed out. Two rows keep both stories, and the second attempt's success
    does not erase the first attempt's cause.
    """
    first_run = _start(task_id)
    rec.record_finish(
        run_id=first_run,
        outcome="retrying",
        error=TimeoutError("upstream did not answer"),
    )
    second_run = _start(task_id, attempt=2)
    rec.record_finish(
        run_id=second_run,
        outcome="succeeded",
        retval={"detail_code": "probe.ok", "detail_params": {"listed": 3}},
    )

    first, second = _rows(session, task_id)

    assert (first.attempt, first.outcome) == (1, "retrying")
    assert "TimeoutError" in (first.error or "")
    assert (second.attempt, second.outcome) == (2, "succeeded")
    assert second.result == {"detail_code": "probe.ok", "detail_params": {"listed": 3}}
    assert second.error is None


def test_a_skip_is_recorded_as_a_skip_not_a_success(
    session: Session, task_id: str
) -> None:
    """Celery reports SUCCESS for a task that returned without doing anything.

    Storing that verbatim would make a feed that has been unreachable for a
    week look like seven healthy runs.
    """
    run_id = _start(task_id)
    rec.record_finish(
        run_id=run_id,
        outcome="succeeded",
        retval={"skipped_reason": "feed_unavailable"},
    )

    (row,) = _rows(session, task_id)

    assert row.outcome == "skipped"
    assert row.skipped_reason == "feed_unavailable"


def test_an_unfinished_run_stays_open(session: Session, task_id: str) -> None:
    """A worker killed mid-task never reaches the closing handler.

    The open row is the only trace that death leaves, so it must not be
    mistaken for a run that completed.
    """
    _start(task_id)

    (row,) = _rows(session, task_id)

    assert row.finished_at is None
    assert row.outcome is None


def test_closing_twice_does_not_reopen_a_finished_row(
    session: Session, task_id: str
) -> None:
    """Celery can fire postrun more than once in some failure modes.

    Only an open row or an ``interrupted`` one is written, so a second call
    finds nothing and the first verdict stands.
    """
    run_id = _start(task_id)
    rec.record_finish(run_id=run_id, outcome="failed")
    rec.record_finish(run_id=run_id, outcome="succeeded")

    (row,) = _rows(session, task_id)

    assert row.outcome == "failed"


def test_a_second_delivery_closes_the_first_row_and_not_other_attempts(
    session: Session, task_id: str
) -> None:
    other_attempt = _start(task_id, attempt=2)
    first = _start(task_id)
    second = _start(task_id)

    rows = {row.id: row for row in _rows(session, task_id)}
    assert rows[first].outcome == "interrupted"
    assert rows[first].result == {"detail_code": "task_run.redelivered"}
    assert rows[first].finished_at is not None
    assert (rows[second].outcome, rows[other_attempt].outcome) == (None, None)


def test_a_run_taken_for_dead_reports_its_own_end(session: Session, task_id: str) -> None:
    first = _start(task_id)
    second = _start(task_id)
    rec.record_finish(run_id=second, outcome="succeeded", retval={"detail_code": "probe.two"})
    before = next(r for r in _rows(session, task_id) if r.id == second).finished_at

    rec.record_finish(run_id=first, outcome="failed", error=TimeoutError("late"))

    rows = {row.id: row for row in _rows(session, task_id)}
    assert (rows[first].outcome, rows[first].result) == ("failed", None)
    assert (rows[first].error or "").startswith("TimeoutError")
    assert (rows[second].outcome, rows[second].finished_at) == ("succeeded", before)
    # SQL NULL, not the JSON value null.
    assert session.scalar(
        text("SELECT result IS NULL FROM task_runs WHERE id = :i"), {"i": first}
    )


@pytest.mark.parametrize("child_first", [True, False])
def test_a_cancel_keeps_its_reason_whichever_process_writes_first(
    session: Session, task_id: str, child_first: bool
) -> None:
    run_id = _start(task_id)

    def child() -> None:
        rec.record_finish(run_id=run_id, outcome="interrupted")

    def parent() -> None:
        rec.record_stopped_by_parent(
            celery_task_id=task_id, attempt=1, detail_code="task_run.cancelled"
        )

    for write in (child, parent) if child_first else (parent, child):
        write()

    (row,) = _rows(session, task_id)
    assert row.outcome == "interrupted"
    assert row.result == {"detail_code": "task_run.cancelled"}


def test_a_cancel_leaves_a_run_that_had_ended(session: Session, task_id: str) -> None:
    rec.record_finish(run_id=_start(task_id), outcome="succeeded")

    rec.record_stopped_by_parent(
        celery_task_id=task_id, attempt=1, detail_code="task_run.cancelled"
    )

    (row,) = _rows(session, task_id)
    assert row.outcome == "succeeded"


def test_the_retention_sweep_deletes_aged_rows_only(
    session: Session, task_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Old history goes; recent history stays.

    Unlike the audit log this table is diagnostic rather than evidential, so
    it is swept. The sweep must not take the rows an operator is currently
    looking at.
    """
    from tasks.operational_retention import operational_retention_task

    old_id = f"{task_id}-old"
    session.execute(
        text(
            "INSERT INTO task_runs (task_name, celery_task_id, attempt, started_at)"
            " VALUES (:n, :c, 1, :t)"
        ),
        {
            "n": "trustedoss.test_probe",
            "c": old_id,
            "t": datetime.now(UTC) - timedelta(days=200),
        },
    )
    session.commit()

    _start(task_id)

    monkeypatch.setenv("TASK_RUN_RETENTION_DAYS", "90")
    operational_retention_task()

    assert _rows(session, old_id) == []
    assert len(_rows(session, task_id)) == 1


def test_a_cancel_adds_its_reason_and_keeps_the_time_the_run_wrote(
    session: Session, task_id: str
) -> None:
    """The child can get to its row before the main process does."""
    rec.record_finish(run_id=_start(task_id), outcome="interrupted")
    (before,) = _rows(session, task_id)
    ended = before.finished_at

    rec.record_stopped_by_parent(
        celery_task_id=task_id, attempt=1, detail_code="task_run.cancelled"
    )

    (after,) = _rows(session, task_id)
    assert (after.outcome, after.result) == ("interrupted", {"detail_code": "task_run.cancelled"})
    assert after.finished_at == ended


def test_a_header_the_column_cannot_hold_does_not_cost_the_row(
    session: Session, task_id: str
) -> None:
    rec.record_start(
        run_id=uuid.uuid4(),
        task_name="trustedoss.test_probe",
        celery_task_id=task_id,
        request_id="r" * 65,
        attempt=1,
        schedule_name="night\x00ly\x1b[31m\n" + "s" * 200,
    )

    (row,) = _rows(session, task_id)
    assert row.request_id == "r" * 64
    assert row.schedule_name == ("nightly[31m" + "s" * 200)[:128]
