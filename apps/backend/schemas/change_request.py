# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Policy change requests over HTTP (stage 4, unit 4-03)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ChangeRequestTargetKind = Literal[
    "check_policy",
    "gate_policy",
    "not_applicable",
    "baseline_key",
    "org_setting",
    "service_attribute",
    "service_link",
]
ChangeRequestState = Literal["pending", "applied", "rejected", "cancelled", "expired"]
ChangeRequestClassification = Literal["loosening", "other"]


class ChangeRequestOut(BaseModel):
    """One policy change request and what became of it."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    group_id: uuid.UUID | None = Field(
        description="The group whose administrators decide. Null for an "
        "organization-wide target, which super admins decide."
    )
    target_kind: ChangeRequestTargetKind
    target_id: uuid.UUID
    target_key: str
    payload: dict[str, Any] = Field(description="The requested change.")
    base_revision: int = Field(
        description="The organization's policy revision the request was made against. "
        "Approving after the revision moved answers 409 (revision_conflict)."
    )
    classification: ChangeRequestClassification
    state: ChangeRequestState
    justification: str | None
    requested_by_user_id: uuid.UUID | None
    decided_by_user_id: uuid.UUID | None
    decision_note: str | None
    closed_at: datetime | None = Field(description="When the request left pending.")
    expires_at: datetime
    created_at: datetime


class ChangeRequestListOut(BaseModel):
    items: list[ChangeRequestOut]
    total: int


class ChangeRequestDecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str | None = Field(default=None, max_length=2000)


__all__ = [
    "ChangeRequestClassification",
    "ChangeRequestDecisionIn",
    "ChangeRequestListOut",
    "ChangeRequestOut",
    "ChangeRequestState",
    "ChangeRequestTargetKind",
]
