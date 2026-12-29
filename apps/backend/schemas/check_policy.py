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

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
)
from pydantic_core import PydanticCustomError

from core.config import block_priority_enabled
from schemas.security_check_read import CheckType

BlockSeverity = Literal["critical", "high", "medium", "low", "info"]
EnforcementMode = Literal["observe", "warn", "block"]
MissingRunMode = Literal["pending", "failed"]
BlockPriority = Literal["urgent", "high", "medium", "low"]
PolicyChangeApproval = Literal["off", "loosening_only", "all"]
WriteOutcome = Literal["applied", "requested"]
Classification = Literal["loosening", "other"]
Origin = Literal["group", "organization", "default"]

#: The field ``BLOCK_PRIORITY_ENABLED`` switches (unit 4-23). While it is off
#: the answers leave it out, from the rows, the effective values and their
#: sources alike, so they are what they were before the column existed.
BLOCK_PRIORITY_FIELD = "block_priority"

_BLOCK_PRIORITY_DESCRIPTION = (
    "The stored finding priority at or above which a finding also counts "
    "against the gate, besides `block_severity`; null for no priority "
    "threshold. Present only while BLOCK_PRIORITY_ENABLED is on."
)


class _SwitchedBlockPriority(BaseModel):
    """Leaves ``block_priority`` out of the answer while its switch is off."""

    @model_serializer(mode="wrap")
    def _without_switched_off_fields(  # type: ignore[no-untyped-def]
        self, handler: SerializerFunctionWrapHandler
    ):
        data = handler(self)
        if isinstance(data, dict) and not block_priority_enabled():
            data.pop(BLOCK_PRIORITY_FIELD, None)
            sources = data.get("sources")
            if isinstance(sources, dict):
                sources.pop(BLOCK_PRIORITY_FIELD, None)
        return data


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
    block_priority: BlockPriority | None = Field(
        default=None,
        description=_BLOCK_PRIORITY_DESCRIPTION
        + " While it is off the field is refused with 422, even as null, and a "
        "write keeps the value the row has.",
    )
    justification: str | None = _JUSTIFICATION

    @field_validator("block_priority", mode="before")
    @classmethod
    def _refuse_while_switched_off(cls, value: object) -> object:
        """With ``BLOCK_PRIORITY_ENABLED`` off the field does not exist: its
        presence, even as ``null``, gets the error any unknown field gets
        (``extra="forbid"``), as before 0139. Runs only when the key is in
        the request; an absent field keeps its default without validation."""
        if not block_priority_enabled():
            raise PydanticCustomError("extra_forbidden", "Extra inputs are not permitted")
        return value


class CheckPolicyDeleteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification: str | None = _JUSTIFICATION


class PolicyChangeSettingsIn(BaseModel):
    """The settings to change; at least one."""

    model_config = ConfigDict(extra="forbid")

    policy_change_approval: PolicyChangeApproval | None = None
    gate_policy_floor: bool | None = None
    gate_reflects_exceptions: bool | None = Field(
        default=None,
        description="Whether the build gate leaves out critical findings an approved "
        "exception released. Turning it on is a loosening. Without effect while the "
        "deployment sets `GATE_FIELD_REFLECTS_EXCEPTIONS`.",
    )
    justification: str | None = _JUSTIFICATION


class CheckPolicyRowOut(_SwitchedBlockPriority):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    group_id: uuid.UUID | None = Field(description="Null for the organization row.")
    check_type: CheckType
    block_severity: BlockSeverity | None
    enforcement_mode: EnforcementMode | None
    missing_run_mode: MissingRunMode | None
    block_priority: BlockPriority | None = Field(
        default=None, description=_BLOCK_PRIORITY_DESCRIPTION
    )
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


class EffectiveCheckPolicyOut(_SwitchedBlockPriority):
    model_config = ConfigDict(from_attributes=True)

    check_type: CheckType
    block_severity: BlockSeverity
    enforcement_mode: EnforcementMode
    missing_run_mode: MissingRunMode
    block_priority: BlockPriority | None = Field(
        default=None, description=_BLOCK_PRIORITY_DESCRIPTION
    )
    commit_status_enforcement_mode: EnforcementMode
    commit_status_observe_reason: str | None
    sources: dict[str, CheckFieldSourceOut]


class PolicyChangeSettingsOut(BaseModel):
    policy_change_approval: PolicyChangeApproval
    gate_policy_floor: bool
    gate_reflects_exceptions: bool = Field(
        description="The organization's own value. A deployment that sets "
        "`GATE_FIELD_REFLECTS_EXCEPTIONS` decides for every organization instead."
    )
    gate_reflects_exceptions_in_force: bool = Field(
        description="What the build gate does now, whoever decided it."
    )
    gate_reflects_exceptions_decided_by: Literal["organization", "deployment"] = Field(
        description="`deployment` while `GATE_FIELD_REFLECTS_EXCEPTIONS` is set."
    )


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
    project_archived: bool = Field(
        default=False,
        description="True when that project is archived: the change reaches it "
        "when it is restored.",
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
    affected_project_count: int = Field(
        description="Projects the write reaches, archived ones included."
    )
    loosened_project_count: int = Field(
        description="Of those, the projects judged more loosely afterwards."
    )
    gate_passing_project_count: int | None = Field(
        default=None,
        description="Only for a write that turns `gate_reflects_exceptions` on: the "
        "projects whose gate fails on their current scan and passes with it, when "
        "the write was made. Null when it took too long to work out, or more than "
        "5,000 projects have an exception.",
    )


__all__ = [
    "BLOCK_PRIORITY_FIELD",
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
