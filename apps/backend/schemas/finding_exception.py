# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Request and response shapes of the finding exceptions API (unit 2a-11).

An exception accepts the risk of findings for a time, with a reason, a second
person and an expiry date (plan D2-5, UI 9). Four scopes: one finding, a rule
in a project, a path pattern in a project (optionally narrowed to a gate and a
rule), and a rule in a group and the groups below it.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from schemas.security_check_read import CheckType

#: Mirrors of the stored vocabularies; a unit test holds each to its tuple.
ExceptionScope = Literal["finding", "project_rule", "path_pattern", "group_rule"]
ProjectExceptionScope = Literal["finding", "project_rule", "path_pattern"]
ExceptionStatus = Literal["requested", "approved", "rejected", "expired", "revoked"]
ExceptionDecisionKind = Literal["accept", "compensating_control"]

#: Shortest reason an exception is asked for with (the approval request's bar).
JUSTIFICATION_MIN = 10
#: Longest one (the approval request's bound).
JUSTIFICATION_MAX = 4000
#: ``finding_exceptions.revoke_reason`` is ``varchar(2000)``.
REVOKE_REASON_MAX = 2000


def _not_blank(value: str | None) -> str | None:
    if value is not None and not value.strip():
        raise ValueError("must not be blank")
    return value


class _ExceptionRequestBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification: str = Field(
        min_length=JUSTIFICATION_MIN,
        max_length=JUSTIFICATION_MAX,
        description="Why the risk is accepted. The approval request carries the same text.",
    )
    decision_kind: ExceptionDecisionKind = Field(
        description=(
            "`accept`: the risk is accepted as it is. `compensating_control`: "
            "another control mitigates it; say which in the justification."
        )
    )
    expires_on: date = Field(
        description=(
            "Last day the exception applies (UTC). After today and at most "
            "`SECURITY_FINDING_EXCEPTION_MAX_DAYS` days ahead."
        )
    )
    pauses_sla: bool = Field(
        default=False,
        description=(
            "While approved, the covered findings' remediation clock stands still. "
            "Off unless asked for: pausing the SLA is an explicit choice."
        ),
    )
    approval_target_user_id: uuid.UUID | None = Field(
        default=None,
        description=(
            "A Team Admin you ask to approve it. Any Team Admin of the group other "
            "than you may still decide."
        ),
    )

    _justification_not_blank = field_validator("justification")(_not_blank)


class ProjectExceptionCreate(_ExceptionRequestBase):
    """``POST /v1/projects/{project_id}/finding-exceptions``."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "scope_kind": "finding",
                    "security_finding_id": "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
                    "justification": "Only reachable from the admin console behind SSO.",
                    "decision_kind": "compensating_control",
                    "expires_on": "2027-03-31",
                },
                {
                    "scope_kind": "path_pattern",
                    "path_pattern": "tests/**",
                    "check_type": "sast",
                    "justification": "Test fixtures hold deliberately unsafe samples.",
                    "decision_kind": "accept",
                    "expires_on": "2027-03-31",
                },
            ]
        },
    )

    scope_kind: ProjectExceptionScope
    security_finding_id: uuid.UUID | None = Field(
        default=None, description="`finding` scope: the finding. Its gate is the exception's."
    )
    check_type: CheckType | None = Field(
        default=None,
        description=(
            "`project_rule`: required. `path_pattern`: optional, narrows it to one gate. "
            "`finding`: not sent."
        ),
    )
    rule_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=255,
        description="`project_rule`: required. `path_pattern`: optional, needs `check_type`.",
    )
    path_pattern: str | None = Field(
        default=None,
        min_length=1,
        max_length=1024,
        description=(
            "`path_pattern`: a glob over the finding's location. `*` and `?` stay in "
            "one directory, `**` crosses directories."
        ),
    )

    _fields_not_blank = field_validator("rule_id", "path_pattern")(_not_blank)


class GroupExceptionCreate(_ExceptionRequestBase):
    """``POST /v1/groups/{group_id}/finding-exceptions``: a rule in a group and
    every group below it."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "check_type": "iac",
                    "rule_id": "CKV_AWS_18",
                    "justification": "Access logging goes to the central log account.",
                    "decision_kind": "compensating_control",
                    "expires_on": "2027-03-31",
                }
            ]
        },
    )

    check_type: CheckType
    rule_id: str = Field(min_length=1, max_length=255)

    _rule_not_blank = field_validator("rule_id")(_not_blank)


class ExceptionRevoke(BaseModel):
    """``POST .../finding-exceptions/{exception_id}/revoke``."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=REVOKE_REASON_MAX)

    _reason_not_blank = field_validator("reason")(_not_blank)


class FindingExceptionOut(BaseModel):
    """One exception and what it covers today."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": "0b8e7a52-1c55-4c8f-9a43-5f0e1d2c3b4a",
                    "scope_kind": "project_rule",
                    "project_id": "3f0d2a91-7c1b-4d2e-8f3a-9b8c7d6e5f4a",
                    "group_id": "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
                    "security_finding_id": None,
                    "check_type": "sast",
                    "rule_id": "python.lang.security.audit.eval-detected",
                    "path_pattern": None,
                    "justification": "The evaluated string is a constant table.",
                    "decision_kind": "accept",
                    "requested_by_user_id": "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a",
                    "approval_target_user_id": None,
                    "approver_user_id": None,
                    "requested_at": "2026-12-14T09:00:00Z",
                    "approved_at": None,
                    "expires_on": "2027-03-31",
                    "status": "requested",
                    "reject_reason": None,
                    "revoke_reason": None,
                    "closed_at": None,
                    "closed_by_user_id": None,
                    "pauses_sla": True,
                    "approval_id": "7e6d5c4b-3a2f-4e1d-9c8b-7a6f5e4d3c2b",
                    "covered_finding_count": 0,
                    "inherited": False,
                }
            ]
        }
    )

    id: uuid.UUID
    scope_kind: ExceptionScope
    project_id: uuid.UUID | None
    group_id: uuid.UUID = Field(
        description="The group whose admins decide: the project's group, or the rule's group."
    )
    security_finding_id: uuid.UUID | None
    check_type: CheckType | None
    rule_id: str | None
    path_pattern: str | None
    justification: str
    decision_kind: ExceptionDecisionKind
    requested_by_user_id: uuid.UUID | None
    approval_target_user_id: uuid.UUID | None
    approver_user_id: uuid.UUID | None
    requested_at: datetime
    approved_at: datetime | None
    expires_on: date
    status: ExceptionStatus
    reject_reason: str | None
    revoke_reason: str | None
    closed_at: datetime | None
    closed_by_user_id: uuid.UUID | None = Field(
        description="Who rejected or revoked it. Null for an expiry."
    )
    pauses_sla: bool
    approval_id: uuid.UUID | None = Field(
        description="The two-person approval request of this exception, decided or not."
    )
    covered_finding_count: int = Field(
        description="Findings that record this exception now (in this project, for a project list)."
    )
    inherited: bool = Field(
        description="A group rule of the project's group or a group above it, read via the project."
    )
    subject_ref: str | None = Field(
        default=None,
        description=(
            "What a `finding` scope exception names, in the reader's words: the "
            "advisory id of a package finding, the rule id of any other. Null for "
            "the wider scopes, which name their rule or pattern themselves."
        ),
    )
    subject_package_purl: str | None = Field(
        default=None,
        description="The package of a `finding` scope exception on a package finding.",
    )
    subject_location: str | None = Field(
        default=None,
        description="The location of a `finding` scope exception's finding, when it has one.",
    )


class FindingExceptionPage(BaseModel):
    items: list[FindingExceptionOut]
    next_cursor: str | None = Field(
        description="Pass as `cursor` for the next page. Null on the last."
    )


__all__ = [
    "JUSTIFICATION_MAX",
    "JUSTIFICATION_MIN",
    "REVOKE_REASON_MAX",
    "ExceptionDecisionKind",
    "ExceptionRevoke",
    "ExceptionScope",
    "ExceptionStatus",
    "FindingExceptionOut",
    "FindingExceptionPage",
    "GroupExceptionCreate",
    "ProjectExceptionCreate",
    "ProjectExceptionScope",
]
