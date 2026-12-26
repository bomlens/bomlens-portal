# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Gather what the scheduled-tasks screen shows.

The rows come from ``task_runs``, what beat did from ``services.beat_state``,
the schedule from this process's own ``beat_schedule`` and the judgment from
``services.task_health``.

The API process builds the schedule from its own environment, so it may differ
from the one beat runs. An entry beat published that this process does not
schedule is listed by name, with no schedule and never late.

Nothing here counts or sorts the whole of ``task_runs``: the latest row of
each entry is read through ``ix_task_runs_schedule_started``, and the run list
pages by ``(started_at, id)`` without a total.

Never leaves this module: a task's arguments, its return value, or any
``detail_params`` key outside :data:`DETAIL_PARAM_KEYS`.
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Final, cast

import redis as _redis
import structlog
from sqlalchemy import String, column, func, literal, or_, select, true, tuple_
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from models.task_run import TASK_RUN_OUTCOME_VALUES, TaskRun
from schemas.admin_tasks import (
    BeatStatusOut,
    ScheduleSpecOut,
    TaskRunOut,
    TaskRunPageOut,
    TaskScheduleListOut,
    TaskScheduleOut,
)
from services.beat_schedule import (
    beat_schedule,
    describe,
    is_crontab,
    next_crontab_fire,
    period_of,
    previous_fire,
)
from services.beat_state import BeatState, read_beat_state
from services.metrics_service import read_queue_lengths
from services.task_health import (
    TASK_STATES,
    CauseFacts,
    Facts,
    LastRun,
    judge,
    late_cause,
    skipped_needs_attention,
)
from services.task_run_recorder import task_run_retention_days

log = structlog.get_logger("admin.tasks.service")

#: ``result.detail_params`` keys that may be shown. All are counts or the
#: bounds of a sweep's window, so none can name a project, a host or a path.
DETAIL_PARAM_KEYS: Final = frozenset(
    {
        "window_start",
        "window_end",
        "projects",
        "projects_breached",
        "findings_crossed",
        "notifications",
        "notifications_enqueued",
    }
)

#: Publishes are missed for this many of the shortest interval before beat is
#: taken to have stopped.
_STALE_INTERVALS: Final = 3
_INSPECT_TIMEOUT_SECONDS: Final = 1.0
_UNLISTED_PERIOD: Final = timedelta(days=3650)
_RUNNING: Final = "running"
RUN_OUTCOME_FILTERS: Final = (_RUNNING, *TASK_RUN_OUTCOME_VALUES)


class InvalidCursor(ValueError):
    """The ``cursor`` query value is not one this API gave out."""


def _time_limit(task_name: str) -> timedelta:
    """The hard time limit, read from the annotations the worker applies."""
    from tasks.celery_app import _TASK_ANNOTATIONS

    by_name = cast("dict[str, dict[str, int]]", _TASK_ANNOTATIONS[0])
    fallback = cast(Any, _TASK_ANNOTATIONS[1])
    limits = by_name.get(task_name) or fallback.annotate(None)
    return timedelta(seconds=limits["time_limit"])


def _queue_of(entry: Mapping[str, Any]) -> str:
    from tasks.celery_app import celery_app

    queue = (entry.get("options") or {}).get("queue")
    route = (celery_app.conf.task_routes or {}).get(entry["task"]) or {}
    return str(queue or route.get("queue") or celery_app.conf.task_default_queue)


def _stale_after(schedule: Mapping[str, Mapping[str, Any]], now: datetime) -> timedelta:
    periods = [period_of(entry["schedule"], now) for entry in schedule.values()]
    return _STALE_INTERVALS * min(p for p in periods if p is not None)


def _consumed_queues() -> set[str] | None:
    """Queues some worker consumes, or ``None`` when it cannot be asked.

    Blocking; call it in a thread. The engine worker has remote control off, so
    its queue is never in the answer.
    """
    from tasks.celery_app import celery_app

    try:
        replies = celery_app.control.inspect(timeout=_INSPECT_TIMEOUT_SECONDS).active_queues()
    except Exception as exc:  # noqa: BLE001 - a diagnosis, never worth a 500
        log.warning("admin_tasks.inspect_failed", error_type=type(exc).__name__)
        return None
    return {str(q["name"]) for queues in (replies or {}).values() for q in queues}


def _queue_length(queue: str) -> int | None:
    try:
        return read_queue_lengths([queue])[queue]
    except Exception as exc:  # noqa: BLE001 - unreadable, not empty
        log.warning("admin_tasks.queue_length_failed", error_type=type(exc).__name__)
        return None


def _read_beat() -> BeatState | None:
    try:
        return read_beat_state()
    except _redis.RedisError as exc:
        log.warning("admin_tasks.beat_state_unreadable", error_type=type(exc).__name__)
        return None


def _detail(result: Mapping[str, Any] | None) -> tuple[str | None, dict[str, int | str] | None]:
    if not result:
        return None, None
    code = result.get("detail_code")
    params = result.get("detail_params")
    shown = (
        {
            key: value
            for key, value in params.items()
            if key in DETAIL_PARAM_KEYS and isinstance(value, int | str)
        }
        if isinstance(params, dict)
        else {}
    )
    return (code if isinstance(code, str) else None), shown or None


def run_out(row: TaskRun, now: datetime) -> TaskRunOut:
    outcome = row.outcome or _RUNNING
    duration = None
    if row.finished_at is not None and outcome != "interrupted":
        duration = max((row.finished_at - row.started_at).total_seconds(), 0.0)
    detail_code, detail_params = _detail(row.result)
    return TaskRunOut(
        id=row.id,
        schedule_name=row.schedule_name,
        task_name=row.task_name,
        celery_task_id=row.celery_task_id,
        attempt=row.attempt,
        started_at=row.started_at,
        finished_at=row.finished_at,
        outcome=cast(Any, outcome),
        duration_seconds=duration,
        past_time_limit=(
            row.outcome is None and now - row.started_at > _time_limit(row.task_name)
        ),
        skipped_reason=row.skipped_reason,
        skipped_needs_attention=(
            outcome == "skipped" and skipped_needs_attention(row.skipped_reason)
        ),
        detail_code=detail_code,
        detail_params=detail_params,
        error=row.error,
    )


async def _latest_rows(
    session: AsyncSession, names: Iterable[str], *, outcome: str | None = None, count: int = 1
) -> dict[str, list[TaskRun]]:
    """The newest rows of each entry, newest first, one index probe per entry."""
    wanted = func.unnest(literal(list(names), ARRAY(String))).table_valued(column("name", String))
    # A range rather than "=", and ordered by the name too: with "=" the
    # planner drops the name from the ordering, walks ix_task_runs_started_at
    # backwards and filters, which reads the whole table for an entry that runs
    # rarely or never. This ordering only ix_task_runs_schedule_started serves.
    inner = select(TaskRun).where(
        TaskRun.schedule_name >= wanted.c.name, TaskRun.schedule_name <= wanted.c.name
    )
    if outcome is not None:
        inner = inner.where(TaskRun.outcome == outcome)
    latest = (
        inner.order_by(TaskRun.schedule_name, TaskRun.started_at.desc()).limit(count).lateral()
    )
    row = aliased(TaskRun, latest)
    result = await session.execute(select(row).select_from(wanted).join(latest, true()))
    found: dict[str, list[TaskRun]] = {}
    for run in sorted(result.scalars(), key=lambda r: r.started_at, reverse=True):
        found.setdefault(str(run.schedule_name), []).append(run)
    return found


async def list_schedules(
    session: AsyncSession, *, now: datetime | None = None
) -> TaskScheduleListOut:
    now = now or datetime.now(UTC)
    schedule = beat_schedule()
    beat = await asyncio.to_thread(_read_beat)
    unlisted = sorted(set(beat.entries) - set(schedule)) if beat else []
    names = [*schedule, *unlisted]
    recent = await _latest_rows(session, names, count=2)
    needs_success = [n for n, rows in recent.items() if rows[0].outcome != "succeeded"]
    succeeded = await _latest_rows(session, needs_success, outcome="succeeded")
    retention = timedelta(days=task_run_retention_days())
    stale_after = _stale_after(schedule, now)

    items: list[TaskScheduleOut] = []
    late: list[tuple[int, str, str, datetime]] = []
    for name in names:
        entry = schedule.get(name)
        rows = recent.get(name, [])
        row = rows[0] if rows else None
        after_interrupted = len(rows) > 1 and rows[1].outcome == "interrupted"
        last = (
            LastRun(row.started_at, row.outcome, row.skipped_reason, after_interrupted)
            if row
            else None
        )
        task_name = str(entry["task"]) if entry else (row.task_name if row else None)
        beat_schedule_value = entry["schedule"] if entry else None
        period = (
            period_of(beat_schedule_value, now) if entry else _UNLISTED_PERIOD
        ) or _UNLISTED_PERIOD
        cron = entry is not None and is_crontab(beat_schedule_value)
        due = previous_fire(cast(Any, beat_schedule_value), now) if cron else None
        limit = _time_limit(task_name) if task_name else timedelta(0)
        verdict = judge(
            Facts(
                period=period,
                previous_due=due,
                is_crontab=cron,
                last_run=last,
                time_limit=limit,
                beat_readable=beat is not None,
                # An unlisted entry has no schedule to be late against.
                beat_started_at=beat.started_at if beat and entry else None,
                retention=retention,
            ),
            now,
        )
        queue = _queue_of(entry) if entry else None
        if verdict.state == "late" and verdict.due_at is not None and queue is not None:
            late.append((len(items), name, queue, verdict.due_at))

        next_run = None
        if entry:
            if cron:
                next_run = next_crontab_fire(beat_schedule_value, now)
            elif beat is not None:
                anchor = beat.entries.get(name) or beat.started_at
                if anchor is not None:
                    next_run = max(anchor + period, now)
        last_success = None
        if row is not None and row.outcome == "succeeded":
            last_success = row.started_at
        elif name in succeeded:
            last_success = succeeded[name][0].started_at

        items.append(
            TaskScheduleOut(
                name=name,
                task_name=task_name,
                queue=queue,
                schedule=(
                    ScheduleSpecOut(**describe(beat_schedule_value)) if entry else None
                ),
                next_run_at=next_run,
                time_limit_seconds=int(limit.total_seconds()) if task_name else None,
                state=cast(Any, verdict.state),
                needs_attention=verdict.needs_attention,
                due_at=verdict.due_at,
                last_run=run_out(row, now) if row else None,
                last_success_at=last_success,
                previous_interrupted=after_interrupted,
            )
        )

    if late and beat is not None:
        consumed = await asyncio.to_thread(_consumed_queues)
        from tasks.celery_app import _ENGINE_QUEUE

        lengths = {
            queue: await asyncio.to_thread(_queue_length, queue)
            for queue in {queue for _, _, queue, _ in late}
        }
        for index, name, queue, due in late:
            has_consumer = (
                None if consumed is None or queue == _ENGINE_QUEUE else queue in consumed
            )
            items[index].late_cause = cast(
                Any,
                late_cause(
                    CauseFacts(
                        published_at=beat.published_at,
                        entry_published_at=beat.entries.get(name),
                        stale_after=stale_after,
                        queue_length=lengths[queue],
                        has_consumer=has_consumer,
                    ),
                    due,
                    now,
                ),
            )

    rank = TASK_STATES.index
    items.sort(key=lambda item: (not item.needs_attention, rank(item.state), item.name))
    return TaskScheduleListOut(
        generated_at=now,
        beat=_beat_status(beat, stale_after, now),
        retention_days=task_run_retention_days(),
        items=items,
    )


def _beat_status(beat: BeatState | None, stale_after: timedelta, now: datetime) -> BeatStatusOut:
    published = beat.published_at if beat else None
    state = "unknown"
    if published is not None:
        state = "stale" if now - published > stale_after else "ok"
    return BeatStatusOut(
        state=cast(Any, state),
        last_published_at=published,
        started_at=beat.started_at if beat else None,
        stale_after_seconds=int(stale_after.total_seconds()),
    )


async def unknown_filter_value(
    session: AsyncSession, *, schedule: str | None, task: str | None
) -> str | None:
    """Which filter names something this installation has never had, if any.

    Known: scheduled by this process, published by beat, or in the history.
    """
    entries = beat_schedule()
    if schedule is not None and schedule not in entries:
        beat = await asyncio.to_thread(_read_beat)
        if not (beat and schedule in beat.entries):
            seen = await session.execute(
                select(TaskRun.id).where(TaskRun.schedule_name == schedule).limit(1)
            )
            if seen.first() is None:
                return "schedule"
    if task is not None and task not in {str(e["task"]) for e in entries.values()}:
        seen = await session.execute(select(TaskRun.id).where(TaskRun.task_name == task).limit(1))
        if seen.first() is None:
            return "task"
    return None


def encode_cursor(row: TaskRunOut) -> str:
    raw = f"{row.started_at.isoformat()}|{row.id}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode()).decode()
        started, run_id = raw.split("|")
        at = datetime.fromisoformat(started)
        if at.tzinfo is None:
            raise ValueError("naive")
        return at, uuid.UUID(run_id)
    except ValueError as exc:
        raise InvalidCursor(cursor) from exc


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def list_runs(
    session: AsyncSession,
    *,
    schedule: str | None = None,
    task: str | None = None,
    celery_task_id: str | None = None,
    outcome: str | None = None,
    started_from: datetime | None = None,
    started_to: datetime | None = None,
    cursor: str | None = None,
    limit: int = 50,
) -> TaskRunPageOut:
    now = datetime.now(UTC)
    query = select(TaskRun)
    if schedule is not None:
        query = query.where(TaskRun.schedule_name == schedule)
    if task is not None:
        query = query.where(TaskRun.task_name == task)
    if celery_task_id is not None:
        query = query.where(TaskRun.celery_task_id == celery_task_id)
    if outcome == _RUNNING:
        query = query.where(TaskRun.outcome.is_(None))
    elif outcome is not None:
        query = query.where(TaskRun.outcome == outcome)
    if started_from is not None:
        query = query.where(TaskRun.started_at >= _aware(started_from))
    if started_to is not None:
        query = query.where(TaskRun.started_at <= _aware(started_to))
    if cursor is not None:
        at, run_id = decode_cursor(cursor)
        # The first condition lets the started_at index start at the cursor.
        query = query.where(
            TaskRun.started_at <= at,
            or_(TaskRun.started_at < at, tuple_(TaskRun.started_at, TaskRun.id) < (at, run_id)),
        )
    query = query.order_by(TaskRun.started_at.desc(), TaskRun.id.desc()).limit(limit + 1)
    rows = list((await session.execute(query)).scalars())
    items = [run_out(row, now) for row in rows[:limit]]
    has_more = len(rows) > limit
    return TaskRunPageOut(
        items=items,
        has_more=has_more,
        next_cursor=encode_cursor(items[-1]) if has_more else None,
    )


__all__ = [
    "DETAIL_PARAM_KEYS",
    "RUN_OUTCOME_FILTERS",
    "InvalidCursor",
    "decode_cursor",
    "encode_cursor",
    "list_runs",
    "list_schedules",
    "run_out",
    "unknown_filter_value",
]
