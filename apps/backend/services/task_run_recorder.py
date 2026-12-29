# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Write a ``task_runs`` row for each background task execution.

Called from the Celery signal handlers in ``tasks.log_context``. Kept out of
that module because the handlers are about log context and this is about
persistence; mixing them would mean a database failure could take the logging
context down with it.

Every function here swallows its own errors. Recording that a sweep ran is
worth less than the sweep running, so a database hiccup degrades the history
rather than failing the work. The failure is logged, which is the one place
that cannot itself be conditional on the database.

How a task reports its outcome
------------------------------

Nothing is required of a task. If it returns nothing useful the row still
carries name, timing, attempt, outcome and, for a run that failed or is
retried, what it raised (``services.task_run_errors``).

A task that wants to say more returns a dict, and two keys are read from it:

``skipped_reason``
    Turns the outcome into ``skipped``. The task ran but did no work, which
    is neither success nor failure and reads wrongly as either. The
    vocabulary is ``models.sync_state.SKIPPED_REASON_VALUES``.

``detail_code`` / ``detail_params``
    What happened, as a code and its arguments rather than a sentence, so
    counts aggregate and the UI renders EN and KO without prose in the
    database. Same shape ``admin_health_service`` already uses.

Anything else in the returned dict is ignored. The row is a summary, not a
copy of the task's return value: some of those carry snapshots measured in
megabytes.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import ColumnElement, Update, and_, create_engine, func, null, or_, select, update
from sqlalchemy.pool import NullPool

from core.config import database_url_sync
from core.db import sync_session_scope
from core.db_errors import ENGINE_OPTIONS
from models.task_run import TASK_RUN_REDELIVERED, TaskRun
from services.task_run_errors import describe_error

log = structlog.get_logger("services.task_run_recorder")

#: How long the worker's main process may wait to connect, and to write.
_PARENT_WAIT_SECONDS = 3


def task_run_retention_days() -> int:
    """Age (days) past which a task-run row is reclaimed (default 90).

    Ninety matches the audit log's window, which is the closest existing
    precedent for "operational history an admin might look back through".
    Read at call time rather than cached (CLAUDE.md rule 11).
    """
    raw = os.getenv("TASK_RUN_RETENTION_DAYS", "90").strip()
    try:
        # A hundred years at most, which date arithmetic can still take.
        return min(max(int(raw), 0), 36_500) if raw else 90
    except ValueError:
        # Also read by the scheduled-tasks screen, which it must not take down.
        log.warning(
            "task_run.retention_days_invalid", env_var="TASK_RUN_RETENTION_DAYS", fell_back_to=90
        )
        return 90


def record_start(
    *,
    run_id: uuid.UUID,
    task_name: str,
    celery_task_id: str | None,
    request_id: str | None,
    attempt: int,
    schedule_name: str | None = None,
) -> None:
    """Insert the row for a run that has just begun.

    The row is deliberately written before the work rather than after it. A
    task killed mid-flight leaves a row with no ``finished_at``, and that gap
    is the only evidence such a death leaves behind.

    An open row of the same attempt belongs to an earlier delivery of the same
    message, so it is closed as ``interrupted`` in the same transaction. That
    is the likely story, not a certain one: a run that outlives the broker's
    visibility timeout is delivered again while it still works. Such a run
    puts its own result in its row when it ends (see :func:`record_finish`).
    """
    try:
        with sync_session_scope() as session:
            if celery_task_id is not None:
                session.execute(
                    _interrupt_open_runs(celery_task_id, max(attempt, 1), TASK_RUN_REDELIVERED)
                )
            session.add(
                TaskRun(
                    id=run_id,
                    task_name=task_name,
                    celery_task_id=celery_task_id,
                    request_id=_header_text(request_id, 64),
                    schedule_name=_header_text(schedule_name, 128),
                    attempt=max(attempt, 1),
                    started_at=datetime.now(UTC),
                )
            )
            # sync_session_scope does not commit on exit: the scan pipeline
            # mixes intermediate and terminal commits, so the helper leaves
            # the decision to the caller. Forgetting it here writes nothing
            # and raises nothing.
            session.commit()
    except Exception as exc:  # noqa: BLE001 - history must not fail the task
        log.warning("task_run.record_start_failed", task_name=task_name, error=describe_error(exc))


def record_finish(
    *,
    run_id: uuid.UUID,
    outcome: str,
    retval: Any = None,
    error: BaseException | None = None,
) -> None:
    """Close the row this execution opened, and no other.

    Matched on the row's own id. ``(celery_task_id, attempt)`` is not enough:
    a message delivered twice has two rows with the same pair.

    A row somebody else closed as ``interrupted`` is written over, because the
    run reporting its own end knows better. Any other closed row stands.
    """
    try:
        fields: dict[str, Any] = {
            "finished_at": datetime.now(UTC),
            "outcome": outcome,
            "error": describe_error(error) if error is not None else None,
            "skipped_reason": None,
            # A SQL NULL: a bare None would store the JSON value ``null``.
            "result": null(),
        }
        fields.update(_summary_fields(retval))
        if fields["skipped_reason"]:
            fields["outcome"] = "skipped"

        with sync_session_scope() as session:
            session.execute(_close_own_run(run_id, fields))
            session.commit()
    except Exception as exc:  # noqa: BLE001 - history must not fail the task
        log.warning("task_run.record_finish_failed", error=describe_error(exc))


def record_stopped_by_parent(
    *,
    celery_task_id: str,
    attempt: int,
    detail_code: str | None = None,
    timed_out_run: uuid.UUID | None = None,
    error: BaseException | None = None,
) -> None:
    """Close a row from the worker's main process.

    The process that opened it was killed and cannot. Either ``detail_code``
    (cancelled, or thrown away as expired: every open row of the attempt
    becomes ``interrupted``) or ``timed_out_run`` (the hard time limit: that
    row alone becomes ``failed``, since the message is not delivered again).

    Uses a connection of its own, closed before returning. The main process
    forks the pool's children, and a child must not inherit an open one from
    ``core.db``'s pool. The waits are bounded because the main process does
    nothing else meanwhile. One is not: a peer that takes the query and then
    never answers.
    """
    try:
        if timed_out_run is not None:
            statement = _close_own_run(
                timed_out_run,
                {
                    "finished_at": datetime.now(UTC),
                    "outcome": "failed",
                    "error": describe_error(error) if error is not None else None,
                },
            )
        elif detail_code is not None:
            statement = _interrupt_open_runs(celery_task_id, attempt, detail_code)
        else:
            return
        engine = create_engine(
            database_url_sync(),
            **ENGINE_OPTIONS,
            poolclass=NullPool,
            connect_args={
                "connect_timeout": _PARENT_WAIT_SECONDS,
                # The server enforces ``statement_timeout``, so it does not
                # help when the network goes silent. This one is the kernel's,
                # in milliseconds.
                "tcp_user_timeout": _PARENT_WAIT_SECONDS * 1000,
            },
        )
        with engine.begin() as connection:
            connection.execute(
                select(func.set_config("statement_timeout", f"{_PARENT_WAIT_SECONDS}s", True))
            )
            connection.execute(statement)
    except Exception as exc:  # noqa: BLE001 - never stop the worker over history
        log.warning("task_run.record_stopped_failed", error=describe_error(exc))


def _header_text(value: str | None, limit: int) -> str | None:
    """A message header as its column can hold it: printable, and cut to fit.

    A value the column refuses would cost the whole row.
    """
    if not value:
        return None
    return "".join(char for char in value if char.isprintable())[:limit] or None


def _interrupt_open_runs(celery_task_id: str, attempt: int, detail_code: str) -> Update:
    """Also a run that closed itself as ``interrupted`` without knowing why:
    a cancel makes the child exit, and it may get to its row first. That one
    keeps the time it wrote."""
    return (
        update(TaskRun)
        .where(
            TaskRun.celery_task_id == celery_task_id,
            TaskRun.attempt == attempt,
            or_(
                TaskRun.outcome.is_(None),
                and_(TaskRun.outcome == "interrupted", TaskRun.result.is_(None)),
            ),
        )
        .values(
            finished_at=func.coalesce(TaskRun.finished_at, datetime.now(UTC)),
            outcome="interrupted",
            result={"detail_code": detail_code},
        )
        .execution_options(synchronize_session=False)
    )


def _close_own_run(run_id: uuid.UUID, fields: dict[str, Any]) -> Update:
    replaceable: ColumnElement[bool] = TaskRun.outcome.is_(None)
    if fields["outcome"] != "interrupted":
        replaceable = or_(replaceable, TaskRun.outcome == "interrupted")
    return (
        update(TaskRun)
        .where(TaskRun.id == run_id, replaceable)
        .values(**fields)
        .execution_options(synchronize_session=False)
    )


def _summary_fields(retval: Any) -> dict[str, Any]:
    """Pull the two recognised keys out of a task's return value.

    Returns an empty mapping for anything that is not a dict, which covers
    every task that returns None or a bare count.
    """
    if not isinstance(retval, dict):
        return {}

    fields: dict[str, Any] = {}

    reason = retval.get("skipped_reason")
    if isinstance(reason, str) and reason:
        fields["skipped_reason"] = reason[:64]

    detail_code = retval.get("detail_code")
    if isinstance(detail_code, str) and detail_code:
        result: dict[str, Any] = {"detail_code": detail_code}
        params = retval.get("detail_params")
        if isinstance(params, dict):
            result["detail_params"] = params
        fields["result"] = result

    return fields
