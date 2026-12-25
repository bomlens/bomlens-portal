# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Schemas for ``GET /v1/admin/webhook-deliveries``."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

WebhookProvider = Literal["github", "gitlab"]

#: ``services.webhook_service.WEBHOOK_OUTCOMES`` plus ``none`` (no outcome
#: recorded). ``tests/unit/test_webhook_delivery_admin_contract.py`` holds the
#: two equal.
WebhookOutcomeFilter = Literal[
    "enqueued",
    "ignored",
    "skipped_active_scan",
    "skipped_team_at_capacity",
    "skipped_disk_full",
    "capacity_retry_exhausted",
    "skipped_project_archived",
    "none",
]

#: Which receiver wrote the row. ``commit_status`` deliveries never start a
#: scan; their ``enqueued`` means a commit status was scheduled.
WebhookDeliveryKind = Literal["scan", "commit_status"]


class WebhookDeliveryItem(BaseModel):
    """One recorded delivery. The payload hash and API key are not exposed."""

    id: uuid.UUID
    provider: WebhookProvider
    delivery_id: str
    event_type: str
    received_at: datetime
    outcome: str | None = Field(
        default=None, description="``null`` when no outcome was recorded."
    )
    kind: WebhookDeliveryKind
    project_id: uuid.UUID | None = None
    project_name: str | None = None
    enqueued_scan_id: uuid.UUID | None = None
    redelivery_reprocesses: bool = Field(
        description="Sending this delivery again from the Git host runs it again."
    )
    redelivery_refused: bool = Field(
        description=(
            "The outcome would be run again, but the project no longer accepts "
            "it (deleted, archived, no webhook secret or another provider), so "
            "a redelivery is answered 401."
        )
    )


class WebhookDeliveryListPage(BaseModel):
    """Paginated response of ``GET /v1/admin/webhook-deliveries``."""

    items: list[WebhookDeliveryItem]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    has_more: bool
