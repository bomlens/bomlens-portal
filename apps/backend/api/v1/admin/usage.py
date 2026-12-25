# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
``GET /v1/admin/usage``: scans per month, stage durations and storage by
project. Super-admin only through the parent admin router (existence-hide).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.security import CurrentUser, require_super_admin_or_404
from schemas.admin_usage import AdminUsageOut
from services.admin_usage_service import (
    DEFAULT_MONTHS,
    MAX_MONTHS,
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
    months: int = Query(DEFAULT_MONTHS, ge=1, le=MAX_MONTHS),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> AdminUsageOut:
    try:
        return await get_usage(session, months=months)
    except UsageTimeout as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


__all__ = ["router"]
