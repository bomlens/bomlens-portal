# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/admin/sign-in-failures``: failed sign-ins over the last days.

Gated by the parent admin router (super-admin only, existence-hide).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from schemas.admin_sign_in_failures import SignInFailuresOut
from services.sign_in_failure_report import ReportTooSlow, read_sign_in_failures
from services.sign_in_failure_store import RETENTION_DAYS

router = APIRouter(prefix="/sign-in-failures", tags=["admin"])

TOO_SLOW_TYPE = "urn:trustedoss:problem:sign_in_failures_too_slow"


@router.get(
    "",
    response_model=SignInFailuresOut,
    summary="Failed sign-ins by period, client address and account (admin)",
)
async def get_sign_in_failures(
    request: Request,
    days: int = Query(
        default=7,
        ge=1,
        le=RETENTION_DAYS,
        description="How many days, today included. 1 and 2 are the last 24 and 48 hours.",
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        report = await read_sign_in_failures(session, days=days)
    except ReportTooSlow:
        return problem_response(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            title="The counts could not be read in time",
            detail="Choose fewer days, or try again later.",
            instance=request.url.path,
            type_=TOO_SLOW_TYPE,
        )
    return Response(
        content=report.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


__all__ = ["router"]
