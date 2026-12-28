# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Download history across the installation. Read only.

  - GET /v1/admin/report-downloads: SBOM and report downloads, newest first

Gated by the parent admin router (super-admin only, existence-hide). Not on the
public demo's read allow-list: the list names accounts across every
organization, and the demo records no download of its own.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from schemas.admin_report_downloads import AdminReportDownloadPage, AdminReportType
from services.admin_report_download_service import (
    TYPE_PERIOD_DAYS,
    PeriodRequired,
    list_downloads,
    unknown_filter_value,
)
from services.admin_task_service import InvalidCursor, InvalidTime

router = APIRouter(prefix="/report-downloads", tags=["admin"])

UNKNOWN_FILTER_TYPE = "urn:trustedoss:problem:download_filter_unknown"
INVALID_VALUE_TYPE = "urn:trustedoss:problem:download_filter_invalid"
PERIOD_REQUIRED_TYPE = "urn:trustedoss:problem:download_period_required"


def _problem(request: Request, *, type_: str, title: str, detail: str, field: str) -> Response:
    return problem_response(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        title=title,
        detail=detail,
        instance=request.url.path,
        type_=type_,
        field=field,
    )


def _invalid(request: Request, field: str) -> Response:
    return _problem(
        request,
        type_=INVALID_VALUE_TYPE,
        title="Invalid value",
        detail=f"The {field} value cannot be read.",
        field=field,
    )


@router.get(
    "",
    response_model=AdminReportDownloadPage,
    summary="SBOM and report download history (admin) - newest first, no total",
)
async def get_report_downloads(
    request: Request,
    user_id: uuid.UUID | None = Query(default=None),
    project_id: uuid.UUID | None = Query(default=None),
    team_id: uuid.UUID | None = Query(default=None),
    report_type: AdminReportType | None = Query(default=None, alias="type"),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=100),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    field = await unknown_filter_value(
        session, user_id=user_id, project_id=project_id, team_id=team_id
    )
    if field is not None:
        return _problem(
            request,
            type_=UNKNOWN_FILTER_TYPE,
            title="Unknown filter value",
            detail=f"The {field} filter names nothing this installation has.",
            field=field,
        )
    try:
        page = await list_downloads(
            session,
            user_id=user_id,
            project_id=project_id,
            team_id=team_id,
            report_type=report_type,
            created_from=from_,
            created_to=to,
            cursor=cursor,
            limit=limit,
        )
    except InvalidTime as exc:
        return _invalid(request, exc.field)
    except InvalidCursor:
        return _invalid(request, "cursor")
    except PeriodRequired:
        return _problem(
            request,
            type_=PERIOD_REQUIRED_TYPE,
            title="Period required",
            detail=(
                "Filtering by type alone needs a user, a project, or a period of at "
                f"most {TYPE_PERIOD_DAYS} days."
            ),
            field="from",
        )
    return Response(content=page.model_dump_json(), media_type="application/json")


__all__ = ["router"]
