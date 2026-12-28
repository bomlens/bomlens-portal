# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response models for ``GET /v1/dashboard/action-queue``.

Every field answers "what should someone do next", so each bucket carries
enough to act without a second request: a project id to link to, a name to
show, and the number that makes it urgent.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class GateBlockedProject(BaseModel):
    """A project whose latest succeeded scan trips the build gate."""

    project_id: uuid.UUID
    project_name: str
    scan_id: uuid.UUID = Field(
        description="The scan the verdict was computed from — the latest succeeded one."
    )
    critical_cve_count: int = Field(
        ge=0,
        description=(
            "Open critical findings, without those an approved exception "
            "released while ``GATE_FIELD_REFLECTS_EXCEPTIONS`` is on. Zero "
            "when something else blocks."
        ),
    )
    forbidden_license_count: int = Field(
        ge=0,
        description=(
            "Components whose licence resolves to forbidden under the owning "
            "team's policy, or the catalogue category when no policy applies."
        ),
    )
    epss_gate_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Open findings at or above the EPSS gate threshold. Always zero "
            "when GATE_EPSS_THRESHOLD is unset, which disables that condition."
        ),
    )
    malicious_component_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Components the malicious snapshot flags on this scan. An upper "
            "bound: team policy waivers are resolved per project by the gate, "
            "not here."
        ),
    )


class KevSlaBucket(BaseModel):
    """Projects with known-exploited findings against their CISA remediation date.

    Counts projects, not findings: the dashboard links this number to
    ``GET /v1/projects?kev_due=1``, and a number that counted findings would
    never match the rows that link opens. ``overdue`` and ``due_soon`` split
    ``project_count`` without overlap.
    """

    project_count: int = Field(
        ge=0,
        description=(
            "Projects whose latest succeeded scan has an open KEV finding past "
            "its due date or due within the next week. The rows "
            "`GET /v1/projects?kev_due=1` returns."
        ),
    )
    overdue: int = Field(
        ge=0,
        description="Of those, projects with at least one open KEV finding past its due date.",
    )
    due_soon: int = Field(
        ge=0,
        description=(
            "Of those, projects whose open KEV findings are all due within the "
            "next week, none overdue. Still actionable."
        ),
    )


class StaleProject(BaseModel):
    """A project nothing has successfully scanned recently."""

    project_id: uuid.UUID
    project_name: str
    last_succeeded_at: datetime | None = Field(
        default=None,
        description="Null when no scan has ever succeeded — registered and never run.",
    )


class ActionQueue(BaseModel):
    """The work waiting on a person, across every project the caller can see."""

    pending_approvals: int = Field(
        ge=0, description="Component approvals in pending or under_review."
    )
    kev_sla: KevSlaBucket
    gate_blocked: list[GateBlockedProject] = Field(
        default_factory=list,
        description=(
            "The first ten blocked projects, worst first. A preview: the "
            "number of blocked projects is `gate_blocked_count`."
        ),
    )
    gate_blocked_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Every project whose latest succeeded scan the build gate blocks. "
            "The rows `GET /v1/projects?gate=blocked` returns."
        ),
    )
    stale_projects: list[StaleProject] = Field(
        default_factory=list,
        description=(
            "The first ten projects not scanned lately, oldest first. A "
            "preview: the number of them is `stale_project_count`."
        ),
    )
    stale_project_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Every project with no successful scan in 14 days (counted from "
            "creation when none ever succeeded). The rows "
            "`GET /v1/projects?stale=1` returns."
        ),
    )
