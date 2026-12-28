# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Notification delivery history. Read only.

  - GET /v1/admin/notifications/deliveries: one line per notification

Gated by the parent admin router (super-admin only, existence-hide). Not on the
public demo's read allow-list: the history covers the whole deployment,
including what other visitors caused.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, require_super_admin_or_404
from notifications.outcome import KINDS
from schemas.admin_notifications import (
    DeliveryChannel,
    DeliveryPageOut,
    DeliveryStatusFilter,
)
from services.admin_notification_service import list_deliveries
from services.admin_task_service import InvalidCursor, InvalidTime

router = APIRouter(prefix="/notifications", tags=["admin"])

INVALID_VALUE_TYPE = "urn:trustedoss:problem:delivery_filter_invalid"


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
    "/deliveries",
    response_model=DeliveryPageOut,
    summary="Notification delivery history (admin) - newest first, no total",
)
async def get_deliveries(
    request: Request,
    status_: DeliveryStatusFilter | None = Query(default=None, alias="status"),
    channel: DeliveryChannel | None = Query(default=None),
    kind: str | None = Query(default=None, max_length=64),
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=100),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    if kind is not None and kind not in KINDS:
        return _invalid(request, "kind")
    try:
        page: DeliveryPageOut = await list_deliveries(
            session,
            status=status_,
            channel=channel,
            kind=kind,
            started_from=from_,
            started_to=to,
            cursor=cursor,
            limit=limit,
        )
    except InvalidTime as exc:
        return _invalid(request, exc.field)
    except InvalidCursor:
        return _invalid(request, "cursor")
    return Response(content=page.model_dump_json(), media_type="application/json")


__all__ = ["router"]
