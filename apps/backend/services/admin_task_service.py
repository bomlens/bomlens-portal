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
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from math import ceil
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
from services.beat_state import BeatState, BeatStateUnreadable, read_beat_state
from services.bounded_reads import blocking_read
from services.metrics_service import read_queue_lengths
from services.task_health import (
    TASK_STATES,
    CauseFacts,
    Facts,
    LastRun,
    beat_state_of,
    judge,
    late_cause,
    sent_since,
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
#: Longer than the question's own socket limits together.
_ASK_WORKERS_SECONDS: Final = 8.0
#: Most runs read back per entry, whatever the limits are set to.
_MAX_RECENT_RUNS: Final = 200
_UNLISTED_PERIOD: Final = timedelta(days=3650)
#: Entries beat knows and this server does not. A handful when their settings
#: differ; more than this is not something a screen should list.
_MAX_UNLISTED: Final = 50
_RUNNING: Final = "running"
RUN_OUTCOME_FILTERS: Final = (_RUNNING, *TASK_RUN_OUTCOME_VALUES)


class InvalidCursor(ValueError):
    """The ``cursor`` query value is not one this API gave out."""


class InvalidTime(ValueError):
    """A time bound that no timestamp can hold once it is in UTC."""

    def __init__(self, field: str) -> None:
        super().__init__(field)
        self.field = field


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


def _shortest_period(schedule: Mapping[str, Mapping[str, Any]], now: datetime) -> timedelta:
    periods = [period_of(entry["schedule"], now) for entry in schedule.values()]
    return min(p for p in periods if p is not None)


def _recent_runs(schedule: Mapping[str, Mapping[str, Any]], now: datetime) -> int:
    """How many runs to read back per entry to reach one past its time limit.

    The newest, one per period until the limit, and the one beyond it: when a
    worker dies with every run, all of them are left open.
    """
    needed = [2]
    for entry in schedule.values():
        period = period_of(entry["schedule"], now)
        if period:
            needed.append(ceil(_time_limit(str(entry["task"])) / period) + 2)
    return min(max(needed), _MAX_RECENT_RUNS)


def _consumed_queues() -> tuple[bool | None, set[str]]:
    """``(whether any worker answered, the queues those consume)``.

    ``None`` when the question could not be asked at all. A busy worker may not
    answer in time, so silence is not "no worker". Blocking; call it in a
    thread. The engine worker has remote control off, so its queue is never in
    the answer.
    """
    # Late: that module reads beat's status from this one.
    from services.admin_health_service import ask_workers

    try:
        replies = ask_workers()
    except Exception as exc:  # noqa: BLE001 - a diagnosis, never worth a 500
        log.warning("admin_tasks.inspect_failed", error_type=type(exc).__name__)
        return None, set()
    if not replies:
        return False, set()
    return True, {str(q["name"]) for queues in replies.values() for q in queues}


def _queue_length(queue: str) -> int | None:
    try:
        return read_queue_lengths([queue])[queue]
    except Exception as exc:  # noqa: BLE001 - unreadable, not empty
        log.warning("admin_tasks.queue_length_failed", error_type=type(exc).__name__)
        return None


def _read_beat() -> BeatState | None:
    try:
        return read_beat_state()
    except (_redis.RedisError, BeatStateUnreadable) as exc:
        log.warning("admin_tasks.beat_state_unreadable", error_type=type(exc).__name__)
        return None


def _earlier_run_went_wrong(rows: Sequence[TaskRun], limit: timedelta, now: datetime) -> bool:
    """Whether the runs before the newest say the task is in trouble.

    Reads back to the newest run that has ended. An open one on the way may
    still be working, as entries sent more often than they may run overlap,
    until it is past the limit: then its worker died with it.
    """
    for row in rows[1:]:
        if row.outcome is not None:
            return row.outcome in ("failed", "interrupted")
        if now - row.started_at > limit:
            return True
    return False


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


@dataclass(frozen=True)
class ScheduleRows:
    """What ``task_runs`` says about the entries, newest runs first."""

    recent: dict[str, list[TaskRun]]
    #: The newest run that succeeded, of an entry whose newest run did not.
    succeeded: dict[str, list[TaskRun]]


@dataclass(frozen=True)
class LateEntry:
    position: int
    name: str
    queue: str
    sent_since: datetime


@dataclass(frozen=True)
class JudgedSchedules:
    beat: BeatStatusOut
    items: list[TaskScheduleOut]
    #: Whose ``late_cause`` :func:`set_late_causes` still has to say.
    late: list[LateEntry]


def unlisted_names(beat: BeatState | None) -> list[str]:
    """The entries beat knows and this process does not schedule."""
    known = (set(beat.entries) | set(beat.anchors)) if beat else set()
    return sorted(known - set(beat_schedule()))


async def read_last_runs(session: AsyncSession, names: Iterable[str]) -> dict[str, TaskRun]:
    """The newest run of each entry that has one."""
    return {name: rows[0] for name, rows in (await _latest_rows(session, names)).items()}


def longest_time_limit(queue: str) -> timedelta:
    """The longest any one task may hold a worker of ``queue``."""
    from tasks.celery_app import _TASK_ANNOTATIONS

    named = cast("dict[str, dict[str, int]]", _TASK_ANNOTATIONS[0])
    # A name without a limit of its own gets the one every other task has.
    limits = [_time_limit("")]
    limits += [_time_limit(name) for name in named if _queue_of({"task": name}) == queue]
    return max(limits)


async def read_schedule_rows(
    session: AsyncSession, names: Iterable[str], now: datetime
) -> ScheduleRows:
    recent = await _latest_rows(session, names, count=_recent_runs(beat_schedule(), now))
    needs_success = [n for n, rows in recent.items() if rows[0].outcome != "succeeded"]
    succeeded = await _latest_rows(session, needs_success, outcome="succeeded")
    return ScheduleRows(recent=recent, succeeded=succeeded)


def beat_stale_after(now: datetime) -> timedelta:
    """How long beat may publish nothing before it is taken to have stopped."""
    return _STALE_INTERVALS * _shortest_period(beat_schedule(), now)


def judge_schedules(
    names: Iterable[str], rows_read: ScheduleRows, beat: BeatState | None, now: datetime
) -> JudgedSchedules:
    """The state of every entry, from facts already read."""
    schedule = beat_schedule()
    recent, succeeded = rows_read.recent, rows_read.succeeded
    retention = timedelta(days=task_run_retention_days())
    beat_status = beat_status_of(beat, now)

    items: list[TaskScheduleOut] = []
    late: list[LateEntry] = []
    for name in names:
        entry = schedule.get(name)
        rows = recent.get(name, [])
        row = rows[0] if rows else None
        task_name = str(entry["task"]) if entry else (row.task_name if row else None)
        beat_schedule_value = entry["schedule"] if entry else None
        period = (
            period_of(beat_schedule_value, now) if entry else _UNLISTED_PERIOD
        ) or _UNLISTED_PERIOD
        cron = entry is not None and is_crontab(beat_schedule_value)
        due = previous_fire(cast(Any, beat_schedule_value), now) if cron else None
        limit = _time_limit(task_name) if task_name else timedelta(0)
        previous_failed = _earlier_run_went_wrong(rows, limit, now)
        last = (
            LastRun(row.started_at, row.outcome, row.skipped_reason, previous_failed)
            if row
            else None
        )
        verdict = judge(
            Facts(
                period=period,
                previous_due=due,
                is_crontab=cron,
                last_run=last,
                time_limit=limit,
                beat_readable=beat is not None,
                # An unlisted entry has no schedule to be late against.
                beat_started_at=beat.started_at if beat else None,
                retention=retention,
                published_at=beat.entries.get(name) if beat else None,
                listed=entry is not None,
            ),
            now,
        )
        queue = _queue_of(entry) if entry else None
        if verdict.state == "late" and verdict.due_at is not None and queue is not None:
            since = sent_since(
                is_crontab=cron,
                due=verdict.due_at,
                last_started=row.started_at if row else None,
            )
            late.append(LateEntry(len(items), name, queue, since))

        next_run = None
        if entry:
            if cron:
                next_run = next_crontab_fire(beat_schedule_value, now)
            elif beat is not None:
                # Where beat counts from: its last publish, or what its
                # schedule file said when it started, whichever is later.
                times = [
                    t for t in (beat.entries.get(name), beat.anchors.get(name)) if t is not None
                ]
                anchor = max(times) if times else beat.started_at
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
                previous_failed=previous_failed,
            )
        )

    return JudgedSchedules(beat=beat_status, items=items, late=late)


def set_late_causes(
    judged: JudgedSchedules,
    beat: BeatState,
    *,
    replied: bool | None,
    consumed: set[str],
    lengths: Mapping[str, int | None],
) -> None:
    """Say why each late entry is late.

    ``replied`` is whether any worker answered, ``None`` when none could be
    asked; ``consumed`` the queues of those that did.
    """
    from tasks.celery_app import _ENGINE_QUEUE

    for entry in judged.late:
        asked = entry.queue != _ENGINE_QUEUE
        judged.items[entry.position].late_cause = cast(
            Any,
            late_cause(
                CauseFacts(
                    beat_state=judged.beat.state,
                    entry_published_at=beat.entries.get(entry.name),
                    sent_since=entry.sent_since,
                    queue_length=lengths[entry.queue],
                    has_consumer=entry.queue in consumed if replied and asked else None,
                    workers_replied=replied if asked else None,
                )
            ),
        )


async def list_schedules(
    session: AsyncSession, *, now: datetime | None = None
) -> TaskScheduleListOut:
    now = now or datetime.now(UTC)
    beat = await asyncio.to_thread(_read_beat)
    names = [*beat_schedule(), *unlisted_names(beat)[:_MAX_UNLISTED]]
    judged = judge_schedules(names, await read_schedule_rows(session, names, now), beat, now)
    items = judged.items

    if judged.late and beat is not None:
        try:
            replied, consumed = await blocking_read(
                "tasks.consumed_queues", _consumed_queues, seconds=_ASK_WORKERS_SECONDS
            )
        except TimeoutError:
            replied, consumed = None, set()
        lengths = {
            queue: await asyncio.to_thread(_queue_length, queue)
            for queue in {entry.queue for entry in judged.late}
        }
        set_late_causes(judged, beat, replied=replied, consumed=consumed, lengths=lengths)

    rank = TASK_STATES.index
    items.sort(key=lambda item: (not item.needs_attention, rank(item.state), item.name))
    return TaskScheduleListOut(
        generated_at=now,
        beat=judged.beat,
        retention_days=task_run_retention_days(),
        items=items,
    )


def beat_status_of(beat: BeatState | None, now: datetime) -> BeatStatusOut:
    shortest = _shortest_period(beat_schedule(), now)
    stale_after = _STALE_INTERVALS * shortest
    state = beat_state_of(
        beat.published_at if beat else None,
        beat.started_at if beat else None,
        first_interval=shortest,
        stale_after=stale_after,
        now=now,
    )
    return BeatStatusOut(
        state=cast(Any, state),
        last_published_at=beat.published_at if beat else None,
        started_at=beat.started_at if beat else None,
        stale_after_seconds=int(stale_after.total_seconds()),
    )


def current_beat_status(now: datetime) -> BeatStatusOut | None:
    """The same beat judgment the screen's header shows, for the health page.

    ``None`` when beat's notes cannot be read. Blocking; call it in a thread.
    """
    beat = _read_beat()
    return None if beat is None else beat_status_of(beat, now)


async def unknown_filter_value(
    session: AsyncSession,
    *,
    schedule: str | None,
    task: str | None,
    scheduled_only: bool = False,
) -> str | None:
    """Which filter names something this installation has never had, if any.

    Known: scheduled by this process, published by beat, or in the history.
    """
    entries = beat_schedule()
    if schedule is not None and schedule not in entries:
        beat = await asyncio.to_thread(_read_beat)
        if not (beat and (schedule in beat.entries or schedule in beat.anchors)):
            seen = await session.execute(
                select(TaskRun.id).where(TaskRun.schedule_name == schedule).limit(1)
            )
            if seen.first() is None:
                return "schedule"
    if task is not None and task not in {str(e["task"]) for e in entries.values()}:
        history = select(TaskRun.id).where(TaskRun.task_name == task)
        if scheduled_only:
            history = history.where(TaskRun.schedule_name.is_not(None))
        seen = await session.execute(history.limit(1))
        if seen.first() is None:
            return "task"
    return None


def encode_position(at: datetime, row_id: uuid.UUID) -> str:
    """The cursor for the row at ``(at, row_id)``; read by :func:`decode_cursor`."""
    raw = f"{at.isoformat()}|{row_id}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def encode_cursor(row: TaskRunOut) -> str:
    return encode_position(row.started_at, row.id)


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode()).decode()
        started, run_id = raw.split("|")
        at = datetime.fromisoformat(started)
        if at.tzinfo is None:
            raise ValueError("naive")
        return at.astimezone(UTC), uuid.UUID(run_id)
    except (ValueError, OverflowError) as exc:
        raise InvalidCursor(cursor) from exc


def _utc(value: datetime, field: str) -> datetime:
    """A bound without an offset is UTC. ``0001-01-01`` with a positive offset
    and ``9999-12-31`` with a negative one have no UTC form."""
    try:
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise InvalidTime(field) from exc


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
    scheduled_only: bool = False,
) -> TaskRunPageOut:
    """``scheduled_only`` leaves out runs no beat entry sent: scans and the
    like, whose ids belong to somebody's project."""
    now = datetime.now(UTC)
    query = select(TaskRun)
    if scheduled_only:
        query = query.where(TaskRun.schedule_name.is_not(None))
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
        query = query.where(TaskRun.started_at >= _utc(started_from, "from"))
    if started_to is not None:
        query = query.where(TaskRun.started_at <= _utc(started_to, "to"))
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
    "InvalidTime",
    "beat_stale_after",
    "beat_status_of",
    "current_beat_status",
    "decode_cursor",
    "encode_cursor",
    "encode_position",
    "list_runs",
    "judge_schedules",
    "list_schedules",
    "longest_time_limit",
    "read_last_runs",
    "read_schedule_rows",
    "run_out",
    "set_late_causes",
    "unlisted_names",
    "unknown_filter_value",
]
