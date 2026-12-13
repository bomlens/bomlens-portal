# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Request and response shapes of the security findings write API (unit 2a-09).

A status change of one finding or of a batch, the assignee and ticket, and a
ticket status check. The batch shapes follow the SCA bulk endpoint
(``/vulnerabilities:bulk-transition``): per-row results with a status code and
an outcome token, in request order.
"""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field, model_validator

from schemas.security_finding_read import FindingStatus

#: Most findings one bulk call changes (the SCA cap).
BULK_MAX = 200
#: Longest justification, the bound of an approval request's.
TEXT_MAX = 4000


class SecurityFindingStatusUpdate(BaseModel):
    """``PATCH /v1/projects/{project_id}/findings/{finding_id}/status``."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "status": "false_positive",
                    "justification": "The input is a constant; the rule cannot apply here.",
                    "expected_status": "analyzing",
                },
                {
                    "status": "fixed",
                    "justification": "Key revoked in the provider console and rotated.",
                    "revocation_confirmed": True,
                },
            ]
        },
    )

    status: FindingStatus = Field(description="Target status.")
    justification: str | None = Field(
        default=None,
        max_length=TEXT_MAX,
        description=(
            "Recorded as the finding's analysis justification and in the audit row. "
            "At least 10 characters for `exploitable`, `not_affected` and "
            "`false_positive`, for a secret's `fixed` (it says how the credential "
            "was revoked) and when the target needs a second person."
        ),
    )
    expected_status: FindingStatus | None = Field(
        default=None,
        description=(
            "The status you saw. When given and the finding is no longer in it "
            "(somebody, or an upload, moved it), the answer is 409 and nothing changes."
        ),
    )
    revocation_confirmed: bool = Field(
        default=False,
        description=(
            "A secret's `fixed`: you confirm the credential was revoked. Required "
            "there, ignored for other findings and targets."
        ),
    )


class SecretLocationSelection(BaseModel):
    """Every secret finding of one rule at one location seen on one ref."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=255)
    location_uri: str = Field(min_length=1, max_length=1024)
    ref: str = Field(
        min_length=1,
        max_length=255,
        description="A kept run on this ref reported the finding (`main`, `refs/heads/main`).",
    )


class SecurityFindingBulkStatusUpdate(BaseModel):
    """``POST /v1/projects/{project_id}/findings:bulk-transition``.

    Name the findings either by id or, for secrets, by rule, location and ref:
    a history scan reports one credential once per commit, and revoking it
    closes all of them.
    """

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "finding_ids": ["6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"],
                    "target_status": "analyzing",
                },
                {
                    "secret_location": {
                        "rule_id": "stripe-access-token",
                        "location_uri": "config/settings.py",
                        "ref": "main",
                    },
                    "target_status": "fixed",
                    "justification": "Key revoked in the provider console and rotated.",
                    "revocation_confirmed": True,
                },
            ]
        },
    )

    finding_ids: list[uuid.UUID] | None = Field(
        default=None,
        min_length=1,
        max_length=BULK_MAX,
        description=f"1 to {BULK_MAX} finding ids; duplicates count once.",
    )
    secret_location: SecretLocationSelection | None = Field(
        default=None,
        description=f"Secret findings at one place; refused when more than {BULK_MAX} match.",
    )
    target_status: FindingStatus
    justification: str | None = Field(default=None, max_length=TEXT_MAX)
    revocation_confirmed: bool = False

    @model_validator(mode="after")
    def _one_selection(self) -> SecurityFindingBulkStatusUpdate:
        if (self.finding_ids is None) == (self.secret_location is None):
            raise ValueError("name either finding_ids or secret_location")
        return self


class SecurityFindingBulkResult(BaseModel):
    """One finding's outcome. ``error`` is ``already_at_target`` on a success
    that changed nothing, and null on a change."""

    finding_id: uuid.UUID
    success: bool
    status_code: int = Field(ge=200, le=599)
    error: str | None = Field(
        default=None,
        description=(
            "`not_found`, `forbidden`, `no_status`, `invalid_transition`, "
            "`revocation_required`, or `already_at_target` (a success)."
        ),
    )
    detail: str | None = None
    allowed_to: list[FindingStatus] | None = None


class SecurityFindingBulkResponse(BaseModel):
    target_status: FindingStatus
    total: int = Field(ge=0, description="Distinct findings attempted.")
    succeeded: int = Field(ge=0)
    failed: int = Field(ge=0)
    results: list[SecurityFindingBulkResult]


class SecurityFindingAssignmentUpdate(BaseModel):
    """``PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment``.

    An absent field is left alone; ``null`` clears it. The due date is not
    here: the gate SLA sets it.
    """

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "assignee_user_id": "0b7f6a52-2c1d-4e3f-9a8b-7c6d5e4f3a2b",
                    "ticket_url": "https://tracker.example.com/browse/SEC-12",
                    "ticket_key": "SEC-12",
                }
            ]
        },
    )

    assignee_user_id: uuid.UUID | None = Field(
        default=None,
        description="An active person (not a service account) in the project's group.",
    )
    ticket_url: str | None = Field(
        default=None, max_length=2048, description="An http(s) link without credentials."
    )
    ticket_key: str | None = Field(default=None, max_length=255)


__all__ = [
    "BULK_MAX",
    "SecretLocationSelection",
    "SecurityFindingAssignmentUpdate",
    "SecurityFindingBulkResponse",
    "SecurityFindingBulkResult",
    "SecurityFindingBulkStatusUpdate",
    "SecurityFindingStatusUpdate",
]
