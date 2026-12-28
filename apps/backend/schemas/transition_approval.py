# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Wire shapes for a status change that needs two people.

The response carries both names because the record is the point of the feature:
an audit asking who accepted a risk gets the person who asked and the person who
agreed, from one row, without joining the audit log.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict
from datetime import datetime
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field, model_validator

from core.pagination import Page
from models.transition_approval import (
    TRANSITION_APPROVAL_SUBJECT_COLUMNS,
    TRANSITION_APPROVAL_TARGET_STATUSES,
    ApprovalRequestKind,
    ApprovalSubjectKind,
)
from schemas.change_request import ChangeRequestOut

if TYPE_CHECKING:
    from services.finding_approval_service import ApprovalSubjectDetails

#: The shortest justification a request may carry. Matches the bar the direct
#: VEX transitions already hold callers to, so routing through an approval is
#: not a way to record a thinner reason.
MIN_JUSTIFICATION_LEN = 10

#: The longest justification or decision note accepted. A reason a reviewer
#: reads is a paragraph or two; the bound keeps the queue and the audit diff,
#: which copies the text, from carrying documents.
MAX_TEXT_LEN = 4000


#: The subject a request may name on the way in, by kind: the stored kinds,
#: and ``finding_id``, a scan finding row, which the server resolves to the
#: identity row it links to (stage 2b-17, D2b-12: the API keeps its shape).
REQUEST_SUBJECT_COLUMNS: dict[str, str] = {
    "sca_finding": "finding_id",
    **TRANSITION_APPROVAL_SUBJECT_COLUMNS,
}


class TransitionApprovalRequestIn(BaseModel):
    """Ask for a change that needs a second person, on exactly one subject.

    ``finding_id`` names an SCA or container finding by its scan finding
    row, as it always has; the request is stored on the finding's identity
    row and comes back with ``security_finding_id`` set. The other three
    subjects (a security finding, a hold, an exception) are part of the
    findings workflow and answer 404 while it is switched off, except a
    package finding's.
    """

    finding_id: uuid.UUID | None = Field(default=None, description="An SCA finding.")
    security_finding_id: uuid.UUID | None = Field(
        default=None, description="A finding of a security check gate."
    )
    hold_id: uuid.UUID | None = Field(
        default=None, description="A batch of resolutions held for a person."
    )
    exception_id: uuid.UUID | None = Field(default=None, description="A finding exception.")
    target_status: str = Field(
        description=(
            "What is being asked for. For a finding, a status the policy names; "
            "for a hold, ``fixed``; for an exception, ``approved``."
        )
    )
    justification: str = Field(
        min_length=MIN_JUSTIFICATION_LEN,
        max_length=MAX_TEXT_LEN,
        description=(
            "Why the change is being asked for. Required, and required to be "
            "substantive: the approver has nothing else to judge."
        ),
    )

    revocation_confirmed: bool = Field(
        default=False,
        description=(
            "For a secret finding asked to become ``fixed``: the asker confirms "
            "the credential was revoked, and the justification says how. "
            "Required there, ignored elsewhere."
        ),
    )

    @model_validator(mode="after")
    def _one_subject(self) -> TransitionApprovalRequestIn:
        named = [
            kind
            for kind, column in REQUEST_SUBJECT_COLUMNS.items()
            if getattr(self, column) is not None
        ]
        if len(named) != 1:
            raise ValueError(
                "name exactly one of finding_id, security_finding_id, hold_id, exception_id"
            )
        kind = named[0]
        # An SCA target is checked against the transition matrix after the
        # existence check, as before; the other kinds have a fixed vocabulary.
        if kind != "sca_finding" and (
            self.target_status not in TRANSITION_APPROVAL_TARGET_STATUSES[kind]
        ):
            allowed = ", ".join(TRANSITION_APPROVAL_TARGET_STATUSES[kind])
            raise ValueError(f"target_status for a {kind} request must be one of: {allowed}")
        return self

    @property
    def subject(self) -> tuple[ApprovalRequestKind, uuid.UUID]:
        for kind, column in REQUEST_SUBJECT_COLUMNS.items():
            value = getattr(self, column)
            if value is not None:
                return kind, value  # type: ignore[return-value]
        raise AssertionError("validated to name one subject")


class TransitionApprovalDecisionIn(BaseModel):
    """Approve or reject, as someone other than the requester."""

    approve: bool
    note: str | None = Field(
        default=None,
        max_length=MAX_TEXT_LEN,
        description="Optional reasoning. Kept whether the answer was yes or no.",
    )


class TransitionApprovalOut(BaseModel):
    """One request. ``subject_kind`` says which of the four subject ids is set.

    ``team_id`` is the group of the subject as it is now (the project's group,
    or an exception's own group), not the group recorded when the request was
    opened. ``finding_id`` is always null since 0.31.0: a request on an SCA
    finding is stored on its identity row (``security_finding_id``).
    """

    id: uuid.UUID
    subject_kind: ApprovalSubjectKind
    finding_id: uuid.UUID | None
    security_finding_id: uuid.UUID | None
    hold_id: uuid.UUID | None
    exception_id: uuid.UUID | None
    project_id: uuid.UUID | None = Field(
        description="The subject's project. Null for an exception that is a group rule."
    )
    team_id: uuid.UUID
    target_status: str
    justification: str
    requested_by_user_id: uuid.UUID | None
    state: str
    decided_by_user_id: uuid.UUID | None
    decision_note: str | None
    decided_at: datetime | None
    created_at: datetime
    # What the queue shows of the subject (unit 2b-15). Filled on the queue
    # (``GET``) only; the request and decision responses leave them null.
    check_type: str | None = Field(
        default=None,
        description=(
            "The check the subject belongs to (sca, container, sast, ...)."
        ),
    )
    vulnerability_finding_id: uuid.UUID | None = Field(
        default=None,
        description=(
            "The scan row the project's Vulnerabilities tab opens for a package "
            "finding: the one linked to the identity row on the latest scan that "
            "saw it. Null when no scan row stands behind it."
        ),
    )
    subject_ref: str | None = Field(
        default=None,
        description="The advisory id of a package finding, the rule id of any other.",
    )
    subject_package_purl: str | None = Field(
        default=None, description="The package of a package finding."
    )
    subject_location: str | None = Field(
        default=None, description="Where a code or configuration finding is."
    )
    severity: str | None = Field(default=None, description="The subject finding's severity.")

    @classmethod
    def from_view(
        cls,
        row: object,
        *,
        kind: ApprovalSubjectKind,
        group_id: uuid.UUID,
        project_id: uuid.UUID | None,
        details: ApprovalSubjectDetails | None = None,
    ) -> TransitionApprovalOut:
        names = (
            "id",
            "security_finding_id",
            "hold_id",
            "exception_id",
            "target_status",
            "justification",
            "requested_by_user_id",
            "state",
            "decided_by_user_id",
            "decision_note",
            "decided_at",
            "created_at",
        )
        return cls(
            **{name: getattr(row, name) for name in names},
            finding_id=None,
            subject_kind=kind,
            team_id=group_id,
            project_id=project_id,
            **(asdict(details) if details is not None else {}),
        )


class TransitionApprovalListOut(Page[TransitionApprovalOut]):
    """One page of the queue. Oldest first, so the longest wait is answered first."""

    change_requests: list[ChangeRequestOut] | None = Field(
        default=None,
        description=(
            "The oldest 50 pending policy change requests the caller can see "
            "(stage 4); ``page`` does not move them, ``GET /v1/change-requests`` "
            "pages through all of them. Present only while change requests are "
            "switched on (``CHANGE_REQUESTS_ENABLED``); ``total`` counts ``items`` "
            "only."
        ),
    )
    change_requests_total: int | None = Field(
        default=None,
        ge=0,
        description=(
            "How many pending change requests the caller can see in all. Present "
            "on the same terms as ``change_requests``."
        ),
    )
