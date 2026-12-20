# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response of the observation period counts (unit 4-15)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from schemas.security_check_read import CheckType


class GateObservationCountsOut(BaseModel):
    """One gate's counts while it observed or warned."""

    model_config = ConfigDict(from_attributes=True)

    check_type: CheckType
    observed_commits: int = Field(
        ge=0, description="Commits whose latest verdict ran this gate in `observe` or `warn`."
    )
    would_block_commits: int = Field(
        ge=0, description="Of those, the commits the gate would have stopped in `block`."
    )
    observed_projects: int = Field(ge=0)
    would_block_projects: int = Field(ge=0)


class GateObservationGroupOut(BaseModel):
    group_id: uuid.UUID
    gates: list[GateObservationCountsOut]


class GateObservationOut(BaseModel):
    window_days: int
    since: datetime
    totals: list[GateObservationCountsOut] = Field(
        description="Every gate, summed over everything in scope."
    )
    groups: list[GateObservationGroupOut] = Field(
        description="Per group of the counted projects. Groups with nothing observed are absent."
    )
