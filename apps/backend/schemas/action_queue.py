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
from typing import Literal

from pydantic import BaseModel, Field

#: What fails the gate: its critical clause, then ``gate_checks.sca_blockers``.
GateBlocker = Literal[
    "critical",
    "forbidden_license",
    "epss",
    "kev",
    "eol",
    "incomplete_scan",
    "malicious",
    "source_match_unverified",
]


class GateBlockedProject(BaseModel):
    """A project the build gate blocks on its current scan. The counts and
    ``reason`` are those ``GET /v1/projects/{id}/gate-result`` answers."""

    project_id: uuid.UUID
    project_name: str
    scan_id: uuid.UUID = Field(
        description=(
            "The scan the gate judged: the project's current one, the latest "
            "succeeded scan of the default branch when it has one."
        )
    )
    critical_cve_count: int = Field(
        ge=0,
        description=(
            "Open critical findings the gate counts. Zero when something else "
            "blocks."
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
            "Open findings at or above the EPSS threshold in force for the "
            "project, the gate policy's or GATE_EPSS_THRESHOLD. Zero when "
            "neither sets one."
        ),
    )
    malicious_component_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Components the malicious snapshot flags on this scan and no waiver "
            "of the team's policy covers. Zero while the axis is off."
        ),
    )
    kev_gate_count: int = Field(
        default=0,
        ge=0,
        description="Open findings in the CISA KEV catalog. Zero while the axis is off.",
    )
    eol_gate_count: int = Field(
        default=0,
        ge=0,
        description="Components past end of life. Zero while the axis is off.",
    )
    source_match_blocking_count: int = Field(
        default=0,
        ge=0,
        # Left out at 0: an installation that does not match answers as before.
        exclude_if=lambda value: value == 0,
        description="Libraries of an earlier source match that block, while the match of the "
        "current scan is not confirmed or does not count them. Absent at 0.",
    )
    blocked_by: list[GateBlocker] = Field(
        default_factory=list,
        description=(
            "What fails the gate. `source_match_unverified`: the source match of the "
            "scan is not confirmed, and libraries of an earlier match still block. "
            "`epss`, `kev` or `eol` beside a count of 0 "
            "means the axis had no data to judge with and is set to block then."
        ),
    )
    reason: str | None = Field(
        default=None, description="The gate's `reason`, in English, as `gate-result` gives it."
    )


class GateBlockedBy(BaseModel):
    """Blocked projects per blocker. A project two blockers fail is in both."""

    critical: int = Field(default=0, ge=0)
    forbidden_license: int = Field(default=0, ge=0)
    epss: int = Field(default=0, ge=0)
    kev: int = Field(default=0, ge=0)
    eol: int = Field(default=0, ge=0)
    incomplete_scan: int = Field(default=0, ge=0)
    malicious: int = Field(default=0, ge=0)
    source_match_unverified: int = Field(
        default=0,
        ge=0,
        exclude_if=lambda value: value == 0,
        description="Absent at 0.",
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
            "Projects whose current scan has an open KEV finding past "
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
            "Every project the build gate blocks on its current scan. "
            "The rows `GET /v1/projects?gate=blocked` returns."
        ),
    )
    gate_blocked_by: GateBlockedBy = Field(
        default_factory=GateBlockedBy,
        description="Of all of those, how many each blocker fails.",
    )
    gate_released_count: int | None = Field(
        default=None,
        ge=0,
        exclude_if=lambda value: value is None,
        description=(
            "Projects left out of those because approved exceptions released "
            "every finding the gate would have blocked them for. Absent where "
            "the organization's gate counts excepted findings."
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
