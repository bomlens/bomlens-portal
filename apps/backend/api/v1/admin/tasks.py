# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Scheduled-task history routes. Read only.

  - GET /v1/admin/tasks/schedules: every beat entry, its state and last run
  - GET /v1/admin/tasks/runs: the run history, filtered, newest first

Gated by the parent admin router (super-admin only, existence-hide). The gate
runs before the query values are checked, so a caller without access gets the
same answer for a valid and an invalid filter.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import demo_read_only
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from schemas.admin_tasks import RunOutcome, TaskRunPageOut, TaskScheduleListOut
from services.admin_task_service import (
    InvalidCursor,
    InvalidTime,
    list_runs,
    list_schedules,
    unknown_filter_value,
)

router = APIRouter(prefix="/tasks", tags=["admin"])

UNKNOWN_FILTER_TYPE = "urn:trustedoss:problem:task_filter_unknown"
INVALID_VALUE_TYPE = "urn:trustedoss:problem:task_filter_invalid"


def _json(out: TaskScheduleListOut | TaskRunPageOut) -> Response:
    return Response(
        content=out.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


def _unknown(request: Request, field: str) -> Response:
    return problem_response(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        title="Unknown filter value",
        detail=f"The {field} filter names nothing this installation has.",
        instance=request.url.path,
        type_=UNKNOWN_FILTER_TYPE,
        field=field,
    )


def _invalid(request: Request, field: str) -> Response:
    return problem_response(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        title="Invalid value",
        detail=f"The {field} value cannot be read.",
        instance=request.url.path,
        type_=INVALID_VALUE_TYPE,
        field=field,
    )


@router.get(
    "/schedules",
    response_model=TaskScheduleListOut,
    summary="Scheduled background tasks and their state (admin)",
)
async def get_task_schedules(
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    return _json(await list_schedules(session))


@router.get(
    "/runs",
    response_model=TaskRunPageOut,
    summary="Background task run history (admin) - newest first, no total",
)
async def get_task_runs(
    request: Request,
    schedule: str | None = Query(default=None, max_length=128),
    task: str | None = Query(default=None, max_length=128),
    celery_task_id: str | None = Query(default=None, max_length=64),
    outcome: RunOutcome | None = Query(default=None),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=100),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    for name, value in (("schedule", schedule), ("task", task), ("celery_task_id", celery_task_id)):
        if value is not None and "\x00" in value:
            return _invalid(request, name)
    # The public demo shows the schedule's history, not other people's scans.
    scheduled_only = demo_read_only()
    field = await unknown_filter_value(
        session, schedule=schedule, task=task, scheduled_only=scheduled_only
    )
    if field is not None:
        return _unknown(request, field)
    try:
        page = await list_runs(
            session,
            schedule=schedule,
            task=task,
            celery_task_id=celery_task_id,
            outcome=outcome,
            started_from=from_,
            started_to=to,
            cursor=cursor,
            limit=limit,
            scheduled_only=scheduled_only,
        )
    except InvalidTime as exc:
        return _invalid(request, exc.field)
    except InvalidCursor:
        return _invalid(request, "cursor")
    return _json(page)


__all__ = ["router"]
