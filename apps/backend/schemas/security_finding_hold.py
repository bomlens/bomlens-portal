# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shapes of the hold and scan target retirement API (stage 2a, unit 2a-10).

A hold is a batch of resolutions one baseline run would have made in one
verdict unit (tool family and scan target), kept for a person. The list reads
them per check; a Team Admin releases (the resolutions are recorded) or
dismisses (the findings stay open) them, a batch at a time with per-hold
results in request order, as the finding bulk endpoints answer. Retiring a scan
target stops it from keeping findings open without resolving anything.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from schemas.security_finding_read import HoldReason

HoldStatus = Literal["open", "released", "dismissed"]

#: Most holds one release or dismissal call names.
HOLD_BATCH_MAX = 50
#: Most scan targets one retirement names.
RETIRE_BATCH_MAX = 50
#: Shortest reason for a decision; the length the finding workflow asks for.
REASON_MIN = 10
#: Longest reason recorded with a hold decision (the audit row keeps it).
REASON_MAX = 4000
#: ``security_check_units.retired_reason`` is ``varchar(500)``.
RETIRE_REASON_MAX = 500


def _stripped(value: object) -> object:
    """Strip before the length is checked, so blanks do not count toward the
    minimum (422), as the finding workflow counts a justification."""
    return value.strip() if isinstance(value, str) else value


class HoldUnit(BaseModel):
    """The verdict unit a hold belongs to."""

    unit_id: uuid.UUID
    tool_family: str | None
    scan_target: str
    retired_at: datetime | None


class SecurityFindingHoldItem(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": "0193f1d2-6c3e-7a10-9a51-6f2f1c3b9e01",
                    "check_type": "iac",
                    "unit": {
                        "unit_id": "0193f1d2-6c3e-7a10-9a51-6f2f1c3b9e02",
                        "tool_family": "checkov",
                        "scan_target": "infra/",
                        "retired_at": None,
                    },
                    "run_id": "0193f1d2-6c3e-7a10-9a51-6f2f1c3b9e03",
                    "run_received_at": "2026-12-10T08:00:00Z",
                    "reason": "drop",
                    "status": "open",
                    "finding_count": 21,
                    "held_count": 21,
                    "pending_approval_id": None,
                    "designator_known": True,
                    "decided_by_user_id": None,
                    "decided_at": None,
                    "created_at": "2026-12-10T08:00:05Z",
                }
            ]
        }
    )

    id: uuid.UUID
    check_type: str
    unit: HoldUnit
    run_id: uuid.UUID = Field(description="The baseline run whose resolutions are held.")
    run_received_at: datetime = Field(
        description="A release records the resolutions at this time, the run's place in the order."
    )
    reason: HoldReason
    status: HoldStatus
    finding_count: int = Field(description="Findings held when the hold opened.")
    held_count: int = Field(
        description=(
            "Findings it holds now. Lower than `finding_count` once some left: a later run "
            "showed them again, or a release left them for their own open request."
        )
    )
    pending_approval_id: uuid.UUID | None = Field(
        description="A two-person release request waiting on this hold."
    )
    designator_known: bool = Field(
        description=(
            "Whether the baseline key designation behind the run still names who "
            "designated it; for a run of the portal's own scan, whether who started "
            "the scan was recorded on the run. When it does not, only a super admin "
            "who did not make the key may release the hold."
        )
    )
    decided_by_user_id: uuid.UUID | None = Field(
        description="Null for an open hold and for one an upload or retention closed."
    )
    decided_at: datetime | None
    created_at: datetime


class SecurityFindingHoldPage(BaseModel):
    items: list[SecurityFindingHoldItem]
    next_cursor: str | None = Field(description="Pass as `cursor` for the next page.")


class SecurityFindingHoldDecision(BaseModel):
    """``POST .../holds:release`` and ``.../holds:dismiss``."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "hold_ids": ["0193f1d2-6c3e-7a10-9a51-6f2f1c3b9e01"],
                    "justification": "The module was removed in PR 412; the drop is real.",
                }
            ]
        },
    )

    hold_ids: list[uuid.UUID] = Field(min_length=1, max_length=HOLD_BATCH_MAX)
    justification: str = Field(
        min_length=REASON_MIN,
        max_length=REASON_MAX,
        description="Recorded on the hold's audit row and on each resolution it records.",
    )

    _strip_justification = field_validator("justification", mode="before")(_stripped)


class SecurityFindingHoldResult(BaseModel):
    hold_id: uuid.UUID
    success: bool
    status_code: int
    error: str | None = Field(
        default=None,
        description=(
            "`not_found`, `designator_unknown`, `baseline_key_holder`, `target_retirer`, "
            "`hold_closed`, "
            "`secondary_source`, `approval_required` or `findings_have_open_requests`."
        ),
    )
    detail: str | None = None
    hold_status: HoldStatus | None = Field(
        default=None, description="The hold's status afterwards."
    )
    released_count: int = Field(default=0, description="Findings that left the hold.")
    resolved_count: int = Field(
        default=0,
        description=(
            "Findings the release resolved. A finding another active scan target still "
            "shows leaves the hold without resolving."
        ),
    )
    returned_count: int = Field(
        default=0, description="Dismissal: findings that went back to present in the unit."
    )
    skipped_finding_ids: list[uuid.UUID] = Field(
        default_factory=list,
        description="Findings left in the hold because they have their own open request.",
    )


class SecurityFindingHoldDecisionResponse(BaseModel):
    action: Literal["release", "dismiss"]
    total: int
    succeeded: int
    failed: int
    results: list[SecurityFindingHoldResult]


class ScanTargetRetirement(BaseModel):
    """``POST .../security-checks/{check_type}/targets/retire``."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "unit_ids": ["0193f1d2-6c3e-7a10-9a51-6f2f1c3b9e02"],
                    "reason": "The legacy/ service was deleted; nothing scans it any more.",
                }
            ]
        },
    )

    unit_ids: list[uuid.UUID] = Field(
        min_length=1,
        max_length=RETIRE_BATCH_MAX,
        description="Verdict units (`unit_id` in a finding's `units`, or a hold's `unit`).",
    )
    reason: str = Field(min_length=REASON_MIN, max_length=RETIRE_REASON_MAX)

    _strip_reason = field_validator("reason", mode="before")(_stripped)


class RetiredScanTarget(BaseModel):
    unit_id: uuid.UUID
    tool_family: str | None
    scan_target: str
    retired_at: datetime


class ScanTargetRetirementResult(BaseModel):
    units: list[RetiredScanTarget]
    findings_held: int = Field(
        description=(
            "Findings only these targets still showed, now held (`unit_retired`) for a "
            "Team Admin instead of resolved."
        )
    )


__all__ = [
    "HOLD_BATCH_MAX",
    "REASON_MAX",
    "REASON_MIN",
    "RETIRE_BATCH_MAX",
    "RETIRE_REASON_MAX",
    "HoldStatus",
    "HoldUnit",
    "RetiredScanTarget",
    "ScanTargetRetirement",
    "ScanTargetRetirementResult",
    "SecurityFindingHoldDecision",
    "SecurityFindingHoldDecisionResponse",
    "SecurityFindingHoldItem",
    "SecurityFindingHoldPage",
    "SecurityFindingHoldResult",
]
