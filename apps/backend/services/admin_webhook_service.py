# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Inbound webhook delivery history for the super-admin screen.

Reads ``webhook_deliveries`` only. A delivery refused before it was recorded
(bad signature or token, unknown repository, body too large, rate limit) has
no row. On the public read-only demo the list is narrowed to deliveries of the
demo organisation's projects (:mod:`services.demo_scope`).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Select, and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import demo_read_only
from models import Project, WebhookDelivery
from schemas.webhook_delivery_admin import (
    WebhookDeliveryItem,
    WebhookDeliveryKind,
    WebhookDeliveryListPage,
    WebhookOutcomeFilter,
    WebhookProvider,
)
from services.commit_status_hooks import PIPELINE_DELIVERY_PREFIX
from services.demo_scope import demo_group_ids
from services.webhook_service import (
    GITHUB_APP_DELIVERY_PREFIX,
    receiver_conditions,
    redelivery_reprocesses,
)


def delivery_kind(provider: str, delivery_id: str) -> WebhookDeliveryKind:
    """Which receiver wrote a row, read off the id it was recorded under."""
    prefix = PIPELINE_DELIVERY_PREFIX if provider == "gitlab" else GITHUB_APP_DELIVERY_PREFIX
    return "commit_status" if delivery_id.startswith(prefix) else "scan"


def apply_filters(
    stmt: Select[Any],
    *,
    provider: WebhookProvider | None = None,
    outcome: WebhookOutcomeFilter | None = None,
    project_id: uuid.UUID | None = None,
    event_type: str | None = None,
    delivery_id: str | None = None,
    from_: datetime | None = None,
    to: datetime | None = None,
) -> Select[Any]:
    """The WHERE clauses, shared by the count and the page query."""
    if demo_read_only():
        stmt = stmt.where(
            WebhookDelivery.project_id.in_(
                select(Project.id).where(Project.team_id.in_(demo_group_ids()))
            )
        )
    if provider is not None:
        stmt = stmt.where(WebhookDelivery.provider == provider)
    if outcome == "none":
        stmt = stmt.where(WebhookDelivery.outcome.is_(None))
    elif outcome is not None:
        stmt = stmt.where(WebhookDelivery.outcome == outcome)
    if project_id is not None:
        stmt = stmt.where(WebhookDelivery.project_id == project_id)
    if event_type is not None:
        stmt = stmt.where(WebhookDelivery.event_type == event_type)
    if delivery_id is not None:
        stmt = stmt.where(WebhookDelivery.delivery_id == delivery_id)
    if from_ is not None:
        stmt = stmt.where(WebhookDelivery.received_at >= from_)
    if to is not None:
        stmt = stmt.where(WebhookDelivery.received_at <= to)
    return stmt


def page_statement(*, page: int, page_size: int, **filters: Any) -> Select[Any]:
    """One page of rows, newest first, each with the project's name and whether
    its receiver would still accept a delivery (false for no project)."""
    receivable = and_(
        Project.git_url.isnot(None), *receiver_conditions(WebhookDelivery.provider)
    )
    stmt = apply_filters(
        select(WebhookDelivery, Project.name, receivable.label("receivable")).outerjoin(
            Project, Project.id == WebhookDelivery.project_id
        ),
        **filters,
    )
    return (
        stmt.order_by(WebhookDelivery.received_at.desc(), WebhookDelivery.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )


async def list_webhook_deliveries(
    session: AsyncSession, *, page: int, page_size: int, **filters: Any
) -> WebhookDeliveryListPage:
    count = apply_filters(select(func.count()).select_from(WebhookDelivery), **filters)
    total = int((await session.execute(count)).scalar_one())
    rows = (
        await session.execute(page_statement(page=page, page_size=page_size, **filters))
    ).all()
    items = [
        WebhookDeliveryItem(
            id=row.id,
            provider=row.provider,
            delivery_id=row.delivery_id,
            event_type=row.event_type,
            received_at=row.received_at,
            outcome=row.outcome,
            kind=delivery_kind(row.provider, row.delivery_id),
            project_id=row.project_id,
            project_name=project_name,
            enqueued_scan_id=row.enqueued_scan_id,
            redelivery_reprocesses=redelivery_reprocesses(row.outcome) and bool(receivable),
            redelivery_refused=redelivery_reprocesses(row.outcome) and not receivable,
        )
        for row, project_name, receivable in rows
    ]
    return WebhookDeliveryListPage(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        has_more=page * page_size < total,
    )


__all__ = ["apply_filters", "delivery_kind", "list_webhook_deliveries", "page_statement"]
