# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``risk_v2`` of the current views (stage 3, unit 3-08)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

#: Mirrors of ``services.risk_score.RISK_AXIS_VALUES`` and of
#: ``services.coverage_service.APPLICABILITY_STATES`` without
#: ``not_applicable``, whose axes are left out. A test holds both.
RiskAxisName = Literal[
    "dependency", "container", "code", "secret", "configuration", "runtime", "license"
]
RiskAxisState = Literal["covered", "stale", "failed", "never"]
#: Mirror of ``services.risk_score.RISK_REASON_VALUES``; a test holds it.
RiskAxisReason = Literal["never", "failed", "not_judged"]


class RiskAxis(BaseModel):
    axis: RiskAxisName
    state: RiskAxisState = Field(
        description=(
            "Whether the check behind the axis runs: the security gate's state, and for "
            "`license` the state of the portal's own scans."
        )
    )
    score: float | None = Field(
        ge=0.0,
        le=100.0,
        description=(
            "0 to 100 from the open findings. Null means unknown, never zero; `reason` "
            "says why."
        ),
    )
    reason: RiskAxisReason | None = Field(
        description=(
            "Why `score` is null: `never` (no successful run), `failed` (the newest "
            "attempt failed) or `not_judged` (the check ran but its findings have not "
            "been judged, or the findings workflow is off). Null when there is a score."
        ),
    )


class RiskV2(BaseModel):
    """The per-axis risk of a project as it is now. A check declared not
    applicable has no axis."""

    model: Literal["v2"] = "v2"
    overall: float | None = Field(
        ge=0.0,
        le=100.0,
        description="The worst known axis. Null when no axis is known.",
    )
    axes: list[RiskAxis]
    unknown_axes: int = Field(ge=0, description="Axes listed with a null score.")
