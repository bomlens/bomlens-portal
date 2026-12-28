# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Schemas of the notification delivery history (``/v1/admin/notifications``)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from schemas.admin_tasks import RunOutcome

DeliveryChannel = Literal["email", "slack", "teams", "ticket"]
ChannelState = Literal["permanent", "temporary", "no_record", "sent", "not_configured"]
#: ``failed`` is a filter only: permanent or temporary.
DeliveryStatus = Literal["permanent", "temporary", "sent", "not_configured", "no_record"]
DeliveryStatusFilter = Literal[
    "failed", "permanent", "temporary", "sent", "not_configured", "no_record"
]


class ChannelDeliveryOut(BaseModel):
    channel: DeliveryChannel
    state: ChannelState
    #: Email recipients, or 0 or 1 for a webhook.
    sent: int
    already_sent: int
    not_configured: int
    temporary: int
    permanent: int
    #: Failure codes, and why a channel was not configured.
    codes: list[str]
    #: HTTP or SMTP reply numbers, by the failure code they came with.
    statuses: dict[str, list[int]]


class DeliveryOut(BaseModel):
    """One notification: every attempt of one background task."""

    id: uuid.UUID
    source: Literal["notification", "ticket"]
    kind: str | None
    #: ``no_record``: no result to judge by, as for runs before this version.
    status: DeliveryStatus
    #: How the latest attempt ended. ``retrying`` means another is coming.
    #: ``channels`` come from the latest attempt that left a result, which may be
    #: an earlier one.
    run_outcome: RunOutcome
    attempt: int
    started_at: datetime
    channels: list[ChannelDeliveryOut]


class DeliveryPageOut(BaseModel):
    items: list[DeliveryOut]
    has_more: bool = Field(description="Whether a next page exists. Rows are not counted.")
    next_cursor: str | None = None


__all__ = [
    "ChannelDeliveryOut",
    "ChannelState",
    "DeliveryChannel",
    "DeliveryOut",
    "DeliveryPageOut",
    "DeliveryStatus",
    "DeliveryStatusFilter",
]
