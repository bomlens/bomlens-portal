# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Per-gate check policies over HTTP (stage 4, unit 4-05a).

The literals mirror ``models.security_check_vocab`` and
``models.auth.POLICY_CHANGE_APPROVAL_VALUES``; a unit test holds them together.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from schemas.security_check_read import CheckType

BlockSeverity = Literal["critical", "high", "medium", "low", "info"]
EnforcementMode = Literal["observe", "warn", "block"]
MissingRunMode = Literal["pending", "failed"]
PolicyChangeApproval = Literal["off", "loosening_only", "all"]
WriteOutcome = Literal["applied", "requested"]
Classification = Literal["loosening", "other"]
Origin = Literal["group", "organization", "default"]

_JUSTIFICATION = Field(
    default=None,
    max_length=2000,
    description="Why, recorded on the change request when the write opens one.",
)


class CheckPolicyWriteIn(BaseModel):
    """The row a scope writes for one gate. An omitted field is stored as
    null: the scope stops deciding it and inherits it again."""

    model_config = ConfigDict(extra="forbid")

    block_severity: BlockSeverity | None = None
    enforcement_mode: EnforcementMode | None = None
    missing_run_mode: MissingRunMode | None = None
    justification: str | None = _JUSTIFICATION


class CheckPolicyDeleteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification: str | None = _JUSTIFICATION


class PolicyChangeSettingsIn(BaseModel):
    """The settings to change; at least one."""

    model_config = ConfigDict(extra="forbid")

    policy_change_approval: PolicyChangeApproval | None = None
    gate_policy_floor: bool | None = None
    justification: str | None = _JUSTIFICATION


class CheckPolicyRowOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    group_id: uuid.UUID | None = Field(description="Null for the organization row.")
    check_type: CheckType
    block_severity: BlockSeverity | None
    enforcement_mode: EnforcementMode | None
    missing_run_mode: MissingRunMode | None
    created_by_user_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class CheckFieldSourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    origin: Origin
    group_id: uuid.UUID | None = None
    floored_group_id: uuid.UUID | None = Field(
        default=None,
        description="The nearest group that decided a looser value the "
        "organization's floor overrode.",
    )


class EffectiveCheckPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    check_type: CheckType
    block_severity: BlockSeverity
    enforcement_mode: EnforcementMode
    missing_run_mode: MissingRunMode
    commit_status_enforcement_mode: EnforcementMode
    commit_status_observe_reason: str | None
    sources: dict[str, CheckFieldSourceOut]


class PolicyChangeSettingsOut(BaseModel):
    policy_change_approval: PolicyChangeApproval
    gate_policy_floor: bool


class ProjectCheckPoliciesOut(BaseModel):
    project_id: uuid.UUID
    group_id: uuid.UUID
    chain: list[uuid.UUID] = Field(description="The group chain walked, nearest first.")
    policies: list[EffectiveCheckPolicyOut]


class GroupCheckPoliciesOut(BaseModel):
    group_id: uuid.UUID
    organization_id: uuid.UUID
    chain: list[uuid.UUID]
    rows: list[CheckPolicyRowOut] = Field(description="The group's own rows.")
    effective: list[EffectiveCheckPolicyOut] = Field(
        description="What a project directly in this group resolves to."
    )


class OrganizationCheckPoliciesOut(BaseModel):
    organization_id: uuid.UUID
    rows: list[CheckPolicyRowOut] = Field(description="The organization's rows.")
    floors: list[EffectiveCheckPolicyOut] = Field(
        description="The organization's floor per gate: its row, or the built-in "
        "default where it decides nothing."
    )
    settings: PolicyChangeSettingsOut
    policy_revision: int


class LoosenedFieldOut(BaseModel):
    group_id: uuid.UUID | None = Field(
        description="The group whose effective value loosens; null for the "
        "organization's floor itself."
    )
    project_id: uuid.UUID | None = Field(
        default=None,
        description="The project, for a change that belongs to one project "
        "(a not-applicable declaration or a baseline key).",
    )
    field: str
    before: str | bool | float | list[str] | None
    after: str | bool | float | list[str] | None
    hidden: bool = Field(
        default=False,
        description="True when the group's own value loosens but the organization "
        "floor or the built-in default keeps the effective value today; a later "
        "floor change would bring it into force, so it is a loosening.",
    )


class PolicyWriteOut(BaseModel):
    """What a write did. ``applied``: the change is in force and the policy
    revision moved. ``requested``: nothing changed; a change request waits for
    a second person."""

    outcome: WriteOutcome
    classification: Classification
    change_request_id: uuid.UUID | None = None
    policy: CheckPolicyRowOut | None = Field(
        default=None, description="The row after an applied upsert."
    )
    settings: PolicyChangeSettingsOut | None = Field(
        default=None, description="The settings after an applied settings write."
    )
    policy_revision: int
    loosened: list[LoosenedFieldOut] = Field(
        description="Fields that resolve weaker after the write (at most 100)."
    )
    loosened_count: int
    affected_project_count: int
    loosened_project_count: int


__all__ = [
    "CheckFieldSourceOut",
    "CheckPolicyDeleteIn",
    "CheckPolicyRowOut",
    "CheckPolicyWriteIn",
    "EffectiveCheckPolicyOut",
    "GroupCheckPoliciesOut",
    "LoosenedFieldOut",
    "OrganizationCheckPoliciesOut",
    "PolicyChangeSettingsIn",
    "PolicyChangeSettingsOut",
    "PolicyWriteOut",
    "ProjectCheckPoliciesOut",
]
