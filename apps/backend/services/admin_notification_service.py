# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The notification delivery history, read from ``task_runs``.

One line per notification: the attempts of one dispatch share a Celery task id.
The line is the latest attempt (its time, number and outcome), with the channels
of the latest attempt that left a delivery summary. Each summary already covers
the attempts before it (``tasks.notify``).

The two tasks are queried one at a time so that each walks
``ix_task_runs_name_started`` newest first, then merged. Nothing is counted.
A filter is applied while walking, so a filter that matches little reads
further back, at most as far as ``TASK_RUN_RETENTION_DAYS``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final, cast

from sqlalchemy import (
    ColumnElement,
    Select,
    and_,
    case,
    exists,
    func,
    or_,
    select,
    tuple_,
    type_coerce,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from models.task_run import TaskRun
from notifications.outcome import (
    CHANNELS,
    CODES,
    DETAIL_CODE,
    STATUS_NONE,
    STATUS_PERMANENT,
    STATUS_TEMPORARY,
    STATUS_UNRECORDED,
    STATUS_VALUES,
    ChannelTally,
    known_kind,
)
from schemas.admin_notifications import ChannelDeliveryOut, DeliveryOut, DeliveryPageOut
from services.admin_task_service import _utc, decode_cursor, encode_cursor

NOTIFY_TASK: Final = "trustedoss.send_notification"
TICKET_TASK: Final = "trustedoss.post_ticket_event"
NO_RECORD: Final = STATUS_UNRECORDED


def _has_summary(result: Any) -> ColumnElement[bool]:
    return func.coalesce(result["detail_code"].astext == DETAIL_CODE, False)


def _query(
    task_name: str,
    *,
    status: str | None,
    channel: str | None,
    kind: str | None,
) -> Select[Any]:
    """Every filter but time and cursor, for one task: the latest run of each
    notification and the result that speaks for it."""
    other = aliased(TaskRun)
    superseded = exists().where(
        other.celery_task_id == TaskRun.celery_task_id,
        other.task_name == task_name,
        tuple_(other.started_at, other.id) > tuple_(TaskRun.started_at, TaskRun.id),
    )
    left = aliased(TaskRun)
    latest = (
        select(left.result)
        .where(
            left.celery_task_id == TaskRun.celery_task_id,
            left.task_name == task_name,
            _has_summary(left.result),
        )
        .order_by(left.started_at.desc(), left.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    # Almost every latest run left its own result; only the others are looked
    # up. A run without a task id is not found and speaks for itself.
    delivery = type_coerce(
        case(
            (_has_summary(TaskRun.result), TaskRun.result),
            else_=func.coalesce(latest, TaskRun.result),
        ),
        JSONB,
    )
    summary = _has_summary(delivery)
    params = delivery["detail_params"]
    overall = func.coalesce(params["status"].astext, NO_RECORD)
    query = select(TaskRun, delivery.label("delivery")).where(
        TaskRun.task_name == task_name,
        ~superseded,
        # A notification with no channel outside the portal has no delivery.
        or_(~summary, overall != STATUS_NONE),
    )
    if kind is not None:
        query = query.where(summary, params["kind"].astext == kind)
    if channel is not None:
        query = query.where(summary, params["channels"].has_key(channel))
    if status == NO_RECORD and channel is None:
        query = query.where(or_(~summary, overall == NO_RECORD))
    elif status is not None:
        wanted = (STATUS_PERMANENT, STATUS_TEMPORARY) if status == "failed" else (status,)
        state = overall if channel is None else params["channels"][channel]["state"].astext
        query = query.where(and_(summary, state.in_(wanted)))
    return query


def _delivery(row: TaskRun, stored_result: object) -> DeliveryOut:
    result = stored_result if isinstance(stored_result, dict) else {}
    params = result.get("detail_params") if result.get("detail_code") == DETAIL_CODE else None
    channels: list[ChannelDeliveryOut] = []
    status, kind = NO_RECORD, None
    if isinstance(params, dict):
        kind = known_kind(params.get("kind"))
        channels_in = params.get("channels")
        stored = channels_in if isinstance(channels_in, dict) else {}
        tallies = {
            name: ChannelTally.from_dict(stored[name])
            for name in CHANNELS
            if name in stored
        }
        states = set()
        for name, tally in tallies.items():
            data = tally.to_dict()
            # The stored state, which the filters read too. The counts alone
            # cannot say that an earlier attempt's result was lost.
            known = stored[name].get("state") if isinstance(stored[name], dict) else None
            state = known if known in STATUS_VALUES and known != STATUS_NONE else data["state"]
            states.add(state)
            channels.append(
                ChannelDeliveryOut(
                    channel=cast(Any, name),
                    state=state,
                    sent=data["sent"],
                    already_sent=data["already_sent"],
                    not_configured=data["not_configured"],
                    temporary=data["temporary"],
                    permanent=data["permanent"],
                    codes=[c for c in CODES if any(c in v for v in data["codes"].values())],
                    statuses=data["statuses"],
                )
            )
        status = next((s for s in STATUS_VALUES if s in states), NO_RECORD)
    return DeliveryOut(
        id=row.id,
        source="ticket" if row.task_name == TICKET_TASK else "notification",
        kind=kind,
        status=cast(Any, status),
        run_outcome=cast(Any, row.outcome or "running"),
        attempt=row.attempt,
        started_at=row.started_at,
        channels=channels,
    )


def delivery_queries(
    *,
    status: str | None = None,
    channel: str | None = None,
    kind: str | None = None,
    started_from: datetime | None = None,
    started_to: datetime | None = None,
    cursor: str | None = None,
    limit: int = 50,
) -> list[Select[Any]]:
    """One query per task that can hold a matching line, newest first."""
    if channel is None:
        names: tuple[str, ...] = (NOTIFY_TASK, TICKET_TASK)
    else:
        names = (TICKET_TASK,) if channel == "ticket" else (NOTIFY_TASK,)
    queries = []
    for name in names:
        query = _query(name, status=status, channel=channel, kind=kind)
        if started_from is not None:
            query = query.where(TaskRun.started_at >= _utc(started_from, "from"))
        if started_to is not None:
            query = query.where(TaskRun.started_at <= _utc(started_to, "to"))
        if cursor is not None:
            at, run_id = decode_cursor(cursor)
            # The first condition lets the index start at the cursor.
            query = query.where(
                TaskRun.started_at <= at,
                or_(TaskRun.started_at < at, tuple_(TaskRun.started_at, TaskRun.id) < (at, run_id)),
            )
        queries.append(
            query.order_by(TaskRun.started_at.desc(), TaskRun.id.desc()).limit(limit + 1)
        )
    return queries


async def list_deliveries(
    session: AsyncSession, *, limit: int = 50, **filters: Any
) -> DeliveryPageOut:
    rows: list[Any] = []
    for query in delivery_queries(limit=limit, **filters):
        rows.extend((await session.execute(query)).all())
    rows.sort(key=lambda r: (r[0].started_at, r[0].id), reverse=True)
    items = [_delivery(run, delivery) for run, delivery in rows[:limit]]
    has_more = len(rows) > limit
    return DeliveryPageOut(
        items=items,
        has_more=has_more,
        next_cursor=encode_cursor(cast(Any, items[-1])) if has_more else None,
    )


__all__ = ["NOTIFY_TASK", "TICKET_TASK", "delivery_queries", "list_deliveries"]
