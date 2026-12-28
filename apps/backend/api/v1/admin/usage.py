# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
``GET /v1/admin/usage``: scans per month, stage durations and storage by
project. Super-admin only through the parent admin router (existence-hide).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from schemas.admin_usage import AdminUsageOut
from services.admin_usage_service import (
    DEFAULT_MONTHS,
    MAX_MONTHS,
    USAGE_TIMEOUT_TYPE,
    UsageTimeout,
    get_usage,
)

router = APIRouter(prefix="/usage", tags=["admin"])


@router.get(
    "",
    response_model=AdminUsageOut,
    summary="Scan usage (admin): monthly scans, stage durations, storage by project",
    responses={503: {"description": "The report took longer than its time limit."}},
)
async def get_usage_endpoint(
    request: Request,
    months: int = Query(DEFAULT_MONTHS, ge=1, le=MAX_MONTHS),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> AdminUsageOut | JSONResponse:
    try:
        return await get_usage(session, months=months)
    except UsageTimeout as exc:
        return problem_response(
            status_code=503,
            title="Service Unavailable",
            detail=str(exc),
            instance=request.url.path,
            type_=USAGE_TIMEOUT_TYPE,
        )


__all__ = ["router"]
