# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin database diagnostics: ``GET /v1/admin/database``.

Read-only: connections, long transactions, lock waits and the largest tables of
the portal's database. Auth gated by the parent admin router (super-admin only,
existence-hide for everyone else). Not on the public demo's read allow-list,
because it describes the running host.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from schemas.database_diagnostics import DatabaseDiagnosticsOut
from services.database_diagnostics_service import get_database_diagnostics

router = APIRouter(prefix="/database", tags=["admin"])


@router.get(
    "",
    response_model=DatabaseDiagnosticsOut,
    summary="Database diagnostics (admin): connections, long transactions, lock waits, tables",
)
async def get_database_endpoint(
    session: AsyncSession = Depends(get_db),
) -> DatabaseDiagnosticsOut:
    return await get_database_diagnostics(session)


__all__ = ["router"]
