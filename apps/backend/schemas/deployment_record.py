# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deployment record request and response bodies (stage 3, unit 3-14)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

#: Mirrors ``models.deployment_record.DEPLOYMENT_ENVIRONMENT_VALUES``.
DeploymentEnvironment = Literal["production", "non_production"]
#: Mirrors ``models.deployment_record.DEPLOYMENT_SOURCE_VALUES``.
DeploymentSource = Literal["human", "ci"]

_Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]


class DeploymentReportIn(BaseModel):
    """One deployment, as the reporter says it is."""

    model_config = ConfigDict(extra="forbid")

    service_id: uuid.UUID | None = Field(
        default=None, description="The service. Give this or `service`, not both."
    )
    service: _Name | None = Field(
        default=None,
        description=(
            "The service by name, among the services linked to the project that the "
            "caller can see. Give this or `service_id`, not both."
        ),
    )
    environment: DeploymentEnvironment = Field(
        description="Where it runs. Only `production` moves a priority (model p2)."
    )
    scan_id: uuid.UUID | None = Field(
        default=None,
        description="The project's scan that runs. Give this, `release_label`, or both.",
    )
    release_label: _Name | None = Field(
        default=None,
        description=(
            "The release that runs: the project's live succeeded scans carrying this "
            "`metadata.release` label. Give this, `scan_id`, or both."
        ),
    )

    @model_validator(mode="after")
    def _one_service_and_a_version(self) -> DeploymentReportIn:
        if (self.service_id is None) == (self.service is None):
            raise ValueError("give exactly one of service_id and service")
        if self.scan_id is None and self.release_label is None:
            raise ValueError("give scan_id, release_label, or both")
        return self


class DeploymentRecordOut(BaseModel):
    """A deployment as it was reported. The portal does not check that the
    named scan is what runs."""

    id: uuid.UUID
    service_id: uuid.UUID
    service_name: str
    project_id: uuid.UUID
    project_name: str
    environment: DeploymentEnvironment
    scan_id: uuid.UUID | None = Field(description="The scan as reported.")
    release_label: str | None = Field(description="The release label as reported.")
    resolved_scan_ids: list[uuid.UUID] = Field(
        description=(
            "The project's scans the record names now, newest first: the reported scan "
            "while it exists, and the live succeeded scans carrying the reported label. "
            "Empty when neither is there (yet, or any more)."
        )
    )
    source: DeploymentSource = Field(description="`human` (a session) or `ci` (an API key).")
    reported_by_user_id: uuid.UUID | None = Field(
        description="The person who reported it; null for CI and for a deleted user."
    )
    reported_by_api_key_prefix: str | None = Field(
        description="The prefix of the API key that reported it; null for a person."
    )
    reported_at: datetime
    current: bool = Field(description="The newest record of its service, project and environment.")


__all__ = ["DeploymentRecordOut", "DeploymentReportIn"]
