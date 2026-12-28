# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
``GET /v1/admin/webhook-deliveries``: inbound GitHub / GitLab webhook history.

Super-admin only, existence-hidden (the parent admin router gates it, and the
gate is resolved before the query parameters are validated). The request body
is not stored, so there is no way to replay a delivery from the portal.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import AfterValidator
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.pagination import PAGE_MAX
from core.security import CurrentUser, require_super_admin_or_404
from schemas.webhook_delivery_admin import (
    WebhookDeliveryListPage,
    WebhookOutcomeFilter,
    WebhookProvider,
)
from services.admin_webhook_service import list_webhook_deliveries

router = APIRouter(prefix="/webhook-deliveries", tags=["admin"])

#: No control characters: they cannot be in a stored header value, and a NUL
#: cannot be sent to PostgreSQL at all.
_PRINTABLE = r"^\P{Cc}+$"


def _in_utc_range(value: datetime) -> datetime:
    """Refuse a bound that has no UTC form (year 1 or 9999 pushed past the
    edge by its offset), which the database driver would fail on."""
    try:
        value.astimezone(UTC)
    except (OverflowError, ValueError) as exc:
        raise ValueError("the date is out of range") from exc
    return value


_Bound = Annotated[datetime, AfterValidator(_in_utc_range)]


@router.get(
    "",
    response_model=WebhookDeliveryListPage,
    summary="Inbound webhook deliveries (admin), newest first",
)
async def list_webhook_deliveries_endpoint(
    provider: WebhookProvider | None = Query(default=None),
    outcome: WebhookOutcomeFilter | None = Query(
        default=None, description="``none`` lists rows with no recorded outcome."
    ),
    project_id: uuid.UUID | None = Query(default=None),
    event_type: str | None = Query(
        default=None, max_length=64, pattern=_PRINTABLE, description="Exact match."
    ),
    delivery_id: str | None = Query(
        default=None, max_length=128, pattern=_PRINTABLE, description="Exact match."
    ),
    from_: _Bound | None = Query(default=None, alias="from"),
    to: _Bound | None = Query(default=None),
    page: int = Query(default=1, ge=1, le=PAGE_MAX),
    page_size: int = Query(default=50, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> WebhookDeliveryListPage:
    return await list_webhook_deliveries(
        session,
        page=page,
        page_size=page_size,
        provider=provider,
        outcome=outcome,
        project_id=project_id,
        event_type=event_type,
        delivery_id=delivery_id,
        from_=from_,
        to=to,
    )


__all__ = ["router"]
