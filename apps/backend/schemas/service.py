# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Wire shapes for services (DevSecOps stage 3, unit 3-05).

A service is a deployable unit owned by one group that bundles projects of
that group's tree. The organization is never taken from the client: it is
always the owner group's.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: Written out rather than built from the vocabulary module, so the published
#: schema lists the values; ``tests/unit/test_services_contract.py`` holds
#: them equal to ``models.security_finding_vocab``.
Exposure = Literal["internet", "internal", "unknown"]
Environment = Literal["production", "non_production", "unknown"]
DataClassification = Literal["public", "internal", "confidential", "restricted", "unknown"]
#: ``models.security_check_vocab.REPORTED_ENVIRONMENT_VALUES``, held equal by
#: the same contract test.
ReportedEnvironment = Literal["production", "non_production"]


def _strip_required(value: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError("must not be blank")
    return stripped


def _strip_optional(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


class ServiceCreateIn(BaseModel):
    """POST body. Exposure, environment and data classification start as
    ``unknown`` unless given."""

    model_config = ConfigDict(extra="forbid")

    owner_group_id: uuid.UUID = Field(
        description="The group that owns the service. Its organization is the service's."
    )
    name: str = Field(
        min_length=1, max_length=255, description="Unique among the owner group's services."
    )
    owner_team: str | None = Field(
        default=None,
        max_length=255,
        description="The team that runs the service, as a free-text label. Blank means none.",
    )
    exposure: Exposure = "unknown"
    environment: Environment = "unknown"
    data_classification: DataClassification = "unknown"

    _name = field_validator("name")(_strip_required)
    _owner_team = field_validator("owner_team")(_strip_optional)


class ServiceUpdateIn(BaseModel):
    """PATCH body. Only the fields sent change; ``owner_team: null`` clears it."""

    model_config = ConfigDict(extra="forbid")

    owner_group_id: uuid.UUID | None = Field(
        default=None,
        description=(
            "Move the service to another group. Needs Team Admin of both the old "
            "and the new group."
        ),
    )
    name: str | None = Field(default=None, min_length=1, max_length=255)
    owner_team: str | None = Field(default=None, max_length=255)
    exposure: Exposure | None = None
    environment: Environment | None = None
    data_classification: DataClassification | None = None
    justification: str | None = Field(
        default=None,
        max_length=2000,
        description=(
            "Why, recorded on the change request when the organization asks "
            "for approval of this exposure or environment change. Not stored "
            "on the service."
        ),
    )

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        return None if value is None else _strip_required(value)

    _owner_team = field_validator("owner_team")(_strip_optional)


class ServiceProjectLinkIn(BaseModel):
    """POST body for linking a project."""

    model_config = ConfigDict(extra="forbid")

    project_id: uuid.UUID
    justification: str | None = Field(
        default=None,
        max_length=2000,
        description=(
            "Why, recorded on the change request when the organization asks for "
            "approval and the link lowers the project's service tier."
        ),
    )


class ServiceOut(BaseModel):
    """One service. ``linked_project_count`` counts only the linked projects the
    caller may see, inside the owner group's tree now, and not archived."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    owner_group_id: uuid.UUID
    owner_group_name: str
    name: str
    owner_team: str | None
    exposure: Exposure
    environment: Environment
    data_classification: DataClassification
    linked_project_count: int = Field(ge=0)
    created_at: datetime
    updated_at: datetime


class ServiceLinkedProjectOut(BaseModel):
    """A linked project as the detail lists it."""

    id: uuid.UUID
    name: str
    slug: str
    group_id: uuid.UUID
    linked_at: datetime


class ServiceDetailOut(ServiceOut):
    """A service with the linked projects the caller may see."""

    projects: list[ServiceLinkedProjectOut]


class ServiceHistoryEntryOut(BaseModel):
    """One change of exposure or environment, read from the audit trail.

    ``action`` is ``create`` for the values the service started with. On an
    update, a ``previous_*`` field is set only for the attribute that changed.
    ``lowered`` is true when a change lowers priority under the current
    priority model (``exposure_lowered``, ``environment_lowered`` per field).
    """

    at: datetime
    action: Literal["create", "update"]
    actor_user_id: uuid.UUID | None
    exposure: Exposure | None
    previous_exposure: Exposure | None
    exposure_lowered: bool
    environment: Environment | None
    previous_environment: Environment | None
    environment_lowered: bool
    lowered: bool


class ServiceLinkSuggestionOut(BaseModel):
    """A project whose CI last reported this service and that is not linked
    to it (unit 3-09).

    ``reported_service`` and ``reported_environment`` are what an upload key
    holder sent, not what anybody checked. Linking is a separate request; the
    report changes nothing by itself, and ``reported_environment`` is never
    the service's environment.
    """

    project_id: uuid.UUID
    project_name: str
    project_slug: str
    group_id: uuid.UUID
    reported_service: str = Field(description="As the CI reported it, after normalization.")
    reported_environment: ReportedEnvironment | None = Field(
        description="As the CI reported it in the same upload; null when it sent none."
    )
    reported_at: datetime = Field(description="When the server received that upload.")
    run_id: uuid.UUID = Field(
        description=(
            "The run that carried the report. A replay of its run_key kept the "
            "first upload's values."
        )
    )
    api_key_prefix: str | None = Field(
        description=(
            "Prefix of the key that uploaded the run, as the holder of that key "
            "sent it; not verified. Null for a signed-in upload or a deleted key."
        )
    )
    uploaded_by_user_id: uuid.UUID | None = Field(
        description="Who uploaded the run, or issued its key. Not verified either."
    )


__all__ = [
    "DataClassification",
    "Environment",
    "Exposure",
    "ReportedEnvironment",
    "ServiceCreateIn",
    "ServiceDetailOut",
    "ServiceHistoryEntryOut",
    "ServiceLinkSuggestionOut",
    "ServiceLinkedProjectOut",
    "ServiceOut",
    "ServiceProjectLinkIn",
    "ServiceUpdateIn",
]
