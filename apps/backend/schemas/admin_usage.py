# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response of ``GET /v1/admin/usage``."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class UsageQuantiles(BaseModel):
    p50_seconds: float | None = Field(
        None, title="Median seconds", description="Median; null with no sample."
    )
    p95_seconds: float | None = Field(
        None,
        title="95th percentile seconds",
        description="95th percentile; null with no sample.",
    )
    samples: int


class UsageKinds(BaseModel):
    source: int
    container: int
    sbom: int
    unknown: int = Field(description="Deleted scans whose kind was not recorded.")


class UsageMonth(BaseModel):
    month: str = Field(description="UTC calendar month, YYYY-MM.")
    in_progress: bool = Field(description="The month has not ended yet.")
    scans: int = Field(description="Scans created in the month, deleted ones included.")
    by_kind: UsageKinds
    succeeded: int
    failed: int
    cancelled: int
    unfinished: int = Field(description="Queued or running now.")
    unverifiable: int = Field(description="Deleted scans whose outcome was not recorded.")
    failure_rate: float | None = Field(
        None, description="failed / (succeeded + failed); null when both are zero."
    )
    incomplete: bool = Field(description="The failure rate may leave scans out.")
    wait: UsageQuantiles
    run: UsageQuantiles


class UsageStage(UsageQuantiles):
    stage: str


class UsageProject(BaseModel):
    project_id: uuid.UUID
    name: str
    archived: bool
    artifact_bytes: int
    artifacts: int
    unsized_artifacts: int = Field(description="Artifacts with no recorded size.")
    scans: int = Field(description="Scans of the project that still exist.")


class AdminUsageOut(BaseModel):
    timezone: Literal["UTC"] = "UTC"
    generated_at: datetime
    months: list[UsageMonth] = Field(description="Oldest first, the current month last.")
    undated_deleted_scans: int = Field(
        description="Deleted scans with no recorded creation time, so in no month."
    )
    stage_months: int = Field(description="Recent months the stage durations are read from.")
    stages: list[UsageStage] = Field(
        description="Over the scans of those months that still exist."
    )
    projects: list[UsageProject] = Field(
        description="The 20 projects with the largest recorded artifact size, now."
    )


__all__ = [
    "AdminUsageOut",
    "UsageKinds",
    "UsageMonth",
    "UsageProject",
    "UsageQuantiles",
    "UsageStage",
]
