# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A request to move a finding into a status one person may not reach alone.

The row exists so that accepting risk leaves two names instead of one. Today a
finding can be closed as suppressed by whoever holds the grade, and the record
afterwards shows the outcome and the person who caused it; an organization that
wants the decision agreed by someone else has nowhere to record that agreement,
and an audit asking who signed off has only one name to find.

Since migration 0105 a request names exactly one subject: an SCA finding
(``finding_id``), a security finding (``security_finding_id``), a batch of
held resolutions (``hold_id``) or a finding exception (``exception_id``). The
three new FKs are ``RESTRICT``: the record of who agreed must not disappear
with what it was about. ``finding_id`` keeps its CASCADE until the SCA
judgment moves to the finding layer (stage 2b) and the column is contracted.

Only one request may be open per subject. Two people queueing different
outcomes for the same finding would leave an approver deciding a question they
cannot see the whole of, and whichever landed second would silently overwrite
the first. The partial unique index makes the second request fail rather than
race.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import sql_in_list
from .security_finding_vocab import FINDING_STATUS_VALUES

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: The states a request moves through. Terminal states keep the row: the point
#: of the record is that it survives the decision.
TRANSITION_APPROVAL_STATES: tuple[str, ...] = ("pending", "approved", "rejected")

#: Subject columns added by 0105, each with its own one-open-request index.
TRANSITION_APPROVAL_NEW_SUBJECT_COLUMNS: tuple[str, ...] = (
    "security_finding_id",
    "hold_id",
    "exception_id",
)


#: The kinds of subject a request can name. Not stored; see below.
ApprovalSubjectKind = Literal["sca_finding", "security_finding", "hold", "exception"]

#: The subject a request names, by kind, and the column that names it. The
#: kind is not stored: exactly one column is set (``ck_transition_approvals_one_subject``),
#: so the column is the kind.
TRANSITION_APPROVAL_SUBJECT_COLUMNS: dict[str, str] = {
    "sca_finding": "finding_id",
    "security_finding": "security_finding_id",
    "hold": "hold_id",
    "exception": "exception_id",
}

#: What a request of each kind may ask for (migration 0106). A finding of
#: either layer asks for a status of the one stored vocabulary (D2-2). A hold
#: asks for its held resolutions to be recorded, which is ``fixed`` and nothing
#: else: dismissing a hold keeps findings open and accepts no risk. An
#: exception asks to be approved; refusing or revoking one needs nobody else.
TRANSITION_APPROVAL_TARGET_STATUSES: dict[str, tuple[str, ...]] = {
    # The stored vocabulary of both layers (D2-2); the contract test pins it
    # to ``models.scan.VULN_FINDING_STATUS_VALUES``.
    "sca_finding": FINDING_STATUS_VALUES,
    "security_finding": FINDING_STATUS_VALUES,
    "hold": ("fixed",),
    "exception": ("approved",),
}


def target_status_check_sql() -> str:
    """The body of ``ck_transition_approvals_target_status``, one clause per kind."""
    return " AND ".join(
        f"({column} IS NULL OR target_status IN "
        f"{sql_in_list(TRANSITION_APPROVAL_TARGET_STATUSES[kind])})"
        for kind, column in TRANSITION_APPROVAL_SUBJECT_COLUMNS.items()
    )


class TransitionApproval(Base):
    """One request, and its decision once someone else has made it."""

    __tablename__ = "transition_approvals"

    id: Mapped[uuid.UUID] = mapped_column(UUID_PK, primary_key=True, server_default=GEN_UUID)

    # Nullable since 0105: a row names exactly one subject, and only SCA rows
    # set this column. The SCA approval service refuses rows without it.
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=True,
    )
    security_finding_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("security_findings.id", ondelete="RESTRICT"),
        nullable=True,
    )
    hold_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("security_finding_holds.id", ondelete="RESTRICT"),
        nullable=True,
    )
    exception_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("finding_exceptions.id", ondelete="RESTRICT"),
        nullable=True,
    )
    # Denormalised from the finding's project so the review queue can be
    # scoped without joining three tables on every poll.
    team_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK,
        # Target table renamed teams -> groups by migration 0088
        # (group-hierarchy rollout PR 0-1), see models/component_approval.py
        # for why this FK target must track the rename even though the
        # column name itself is out of this PR's scope.
        ForeignKey("groups.id", ondelete="CASCADE"),
        nullable=False,
    )

    target_status: Mapped[str] = mapped_column(String(32), nullable=False)
    # Required, unlike the justification on a direct transition: the whole
    # reason a second person is involved is that they need something to judge.
    justification: Mapped[str] = mapped_column(Text, nullable=False)

    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    state: Mapped[str] = mapped_column(String(16), nullable=False, server_default="pending")
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # When the agreed change actually landed. An approval authorises exactly
    # one transition: an agreement that stayed valid for ever would let a
    # finding reopened after a suppression be re-suppressed on the strength of
    # the same, older agreement, with nobody asked a second time.
    applied_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'approved', 'rejected')",
            name="ck_transition_approvals_state",
        ),
        CheckConstraint(
            "num_nonnulls(finding_id, security_finding_id, hold_id, exception_id) = 1",
            name="ck_transition_approvals_one_subject",
        ),
        CheckConstraint(target_status_check_sql(), name="ck_transition_approvals_target_status"),
        Index(
            "uq_transition_approvals_open",
            "finding_id",
            unique=True,
            postgresql_where=text("state = 'pending'"),
        ),
        *(
            index
            for column in TRANSITION_APPROVAL_NEW_SUBJECT_COLUMNS
            for index in (
                Index(
                    f"uq_transition_approvals_open_{column.removesuffix('_id')}",
                    column,
                    unique=True,
                    postgresql_where=text("state = 'pending'"),
                ),
                # The partial unique index covers pending rows only; the
                # RESTRICT check has to find decided ones too.
                Index(
                    f"ix_transition_approvals_{column}",
                    column,
                    postgresql_where=text(f"{column} IS NOT NULL"),
                ),
            )
        ),
        Index("ix_transition_approvals_team_state", "team_id", "state"),
    )
