# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who downloaded what, across the whole installation. Read only.

Rows are paged by ``(created_at, id)`` and never counted. Each filter has an
index to be answered from, or is bounded:

- ``user_id``, ``project_id`` and ``team_id`` each walk their own index;
- ``report_type`` has no index, so without a user or a project it needs a
  period of at most :data:`TYPE_PERIOD_DAYS` days, and only that period is read.

An index does not rule out a sequential scan. When one user or project holds
most of the table and the type asked for matches nothing, the planner reads the
whole table (18 ms over 500,000 rows).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Final, cast

from sqlalchemy import Select, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from models import Project, ReportDownload, Team, User
from schemas.admin_report_downloads import (
    AdminDownloadRef,
    AdminDownloadUser,
    AdminReportDownload,
    AdminReportDownloadPage,
)
from services.admin_task_service import _utc, decode_cursor, encode_position

#: Measured over a year of 500,000 rows: a type that matches nothing is read by
#: index up to 60 days and by a scan of the whole table from 75 days.
TYPE_PERIOD_DAYS: Final = 31


class PeriodRequired(ValueError):
    """``report_type`` alone, over no period or too long a one."""


async def unknown_filter_value(
    session: AsyncSession,
    *,
    user_id: uuid.UUID | None,
    project_id: uuid.UUID | None,
    team_id: uuid.UUID | None,
) -> str | None:
    """Which filter names something this installation does not have, if any."""
    for field, model, value in (
        ("user_id", User, user_id),
        ("project_id", Project, project_id),
        ("team_id", Team, team_id),
    ):
        if value is None:
            continue
        found = await session.execute(select(model.id).where(model.id == value))
        if found.first() is None:
            return field
    return None


def download_query(
    *,
    user_id: uuid.UUID | None = None,
    project_id: uuid.UUID | None = None,
    team_id: uuid.UUID | None = None,
    report_type: str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    cursor: str | None = None,
    limit: int = 50,
) -> Select[Any]:
    """The page query, one row more than ``limit`` to tell whether more follow."""
    since = _utc(created_from, "from") if created_from is not None else None
    until = _utc(created_to, "to") if created_to is not None else None
    if report_type is not None and user_id is None and project_id is None:
        if since is None or (until or datetime.now(UTC)) - since > timedelta(
            days=TYPE_PERIOD_DAYS
        ):
            raise PeriodRequired()

    query = (
        select(ReportDownload, User.email, Project.name, Team.name)
        .outerjoin(User, User.id == ReportDownload.user_id)
        .join(Project, Project.id == ReportDownload.project_id)
        .join(Team, Team.id == ReportDownload.team_id)
    )
    order: list[Any] = []
    for column, value in (
        (ReportDownload.user_id, user_id),
        (ReportDownload.project_id, project_id),
        (ReportDownload.team_id, team_id),
    ):
        if value is None:
            continue
        if order:
            query = query.where(column == value)
            continue
        # A range rather than "=", and ordered by the column too: with "=" the
        # planner drops the column from the ordering and may walk the index on
        # created_at backwards and filter, which reads the whole table for a
        # value that has few or old rows.
        query = query.where(column >= value, column <= value)
        order.append(column.desc() if column is ReportDownload.user_id else column.asc())

    if report_type is not None:
        query = query.where(ReportDownload.report_type == report_type)
    if since is not None:
        query = query.where(ReportDownload.created_at >= since)
    if until is not None:
        query = query.where(ReportDownload.created_at <= until)
    if cursor is not None:
        at, row_id = decode_cursor(cursor)
        # The first condition lets the index start at the cursor.
        query = query.where(
            ReportDownload.created_at <= at,
            or_(
                ReportDownload.created_at < at,
                tuple_(ReportDownload.created_at, ReportDownload.id) < (at, row_id),
            ),
        )
    return query.order_by(
        *order, ReportDownload.created_at.desc(), ReportDownload.id.desc()
    ).limit(limit + 1)


async def list_downloads(
    session: AsyncSession, *, limit: int = 50, **filters: Any
) -> AdminReportDownloadPage:
    rows = (await session.execute(download_query(limit=limit, **filters))).all()
    items = [
        AdminReportDownload(
            id=row.id,
            created_at=row.created_at,
            user=AdminDownloadUser(id=row.user_id, email=email) if row.user_id else None,
            project=AdminDownloadRef(id=row.project_id, name=project_name),
            team=AdminDownloadRef(id=row.team_id, name=team_name),
            scan_id=row.scan_id,
            report_type=cast(Any, row.report_type),
            format=row.format,
            size_bytes=row.size_bytes,
        )
        for row, email, project_name, team_name in rows[:limit]
    ]
    has_more = len(rows) > limit
    last = items[-1] if items else None
    return AdminReportDownloadPage(
        items=items,
        has_more=has_more,
        next_cursor=encode_position(last.created_at, last.id) if has_more and last else None,
    )


__all__ = [
    "TYPE_PERIOD_DAYS",
    "PeriodRequired",
    "download_query",
    "list_downloads",
    "unknown_filter_value",
]
