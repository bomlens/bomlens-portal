# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A policy change that waits for a second person (stage 4, unit 4-03, G3-1b).

A change that weakens enforcement (a gate policy, a security check policy, a
not-applicable declaration, a baseline key, an organization setting, a
service's exposure or environment) is not applied on one person's word. The
writer records what was asked for here instead, and a group administrator
other than the requester applies or rejects it (D4-6).

What each target kind names in ``target_id`` (the writers of units 4-05a and
later fill it in and register how the kind is applied):

* ``gate_policy``, ``check_policy``: the group whose policy changes, or the
  organization for its own row (``group_id`` NULL).
* ``not_applicable``, ``baseline_key``: the project; ``target_key`` is the
  check type.
* ``org_setting``: the organization; ``group_id`` is NULL and super admins
  decide.
* ``service_attribute``: the service.
* ``source_match``: the project whose source match evidence is released.

``base_revision`` is ``organizations.policy_revision`` when the request was
made. Approving after the counter moved is refused: the change was worked out
against a policy that is no longer the one in force.

States: ``pending`` until somebody acts; ``applied`` (approved, and the change
made in the same transaction), ``rejected``, ``cancelled`` by the requester,
``expired`` past ``expires_at``. There is no "approved but not applied": an
approval that cannot apply is refused and the request stays pending.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import sql_in_list

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: What a request can be about. Frozen in migration 0157's CHECK;
#: a contract test holds this tuple, the migration's copy and the live CHECK
#: together.
CHANGE_REQUEST_TARGET_KINDS: tuple[str, ...] = (
    "check_policy",
    "gate_policy",
    "not_applicable",
    "baseline_key",
    "org_setting",
    "service_attribute",
    "service_link",
    "source_match",
)

#: Whether the change weakens enforcement anywhere (``policy_strictness``).
CHANGE_REQUEST_CLASSIFICATIONS: tuple[str, ...] = ("loosening", "other")

CHANGE_REQUEST_STATES: tuple[str, ...] = (
    "pending",
    "applied",
    "rejected",
    "cancelled",
    "expired",
)

#: The states a decision moves a request to (``decided_by_user_id`` is set).
CHANGE_REQUEST_DECIDED_STATES: tuple[str, ...] = ("applied", "rejected")


class ChangeRequest(Base):
    """One requested policy change and what became of it."""

    __tablename__ = "change_requests"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    #: The group whose administrators decide; NULL for an organization-wide
    #: target, which super admins decide.
    group_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    target_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    target_key: Mapped[str] = mapped_column(
        String(128), nullable=False, default="", server_default=text("''")
    )
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    base_revision: Mapped[int] = mapped_column(BigInteger, nullable=False)
    classification: Mapped[str] = mapped_column(String(16), nullable=False)
    state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default=text("'pending'")
    )
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["group_id", "organization_id"],
            ["groups.id", "groups.organization_id"],
            ondelete="CASCADE",
            name="fk_change_requests_group",
        ),
        CheckConstraint(
            f"target_kind IN {sql_in_list(CHANGE_REQUEST_TARGET_KINDS)}",
            name="ck_change_requests_target_kind",
        ),
        CheckConstraint(
            f"classification IN {sql_in_list(CHANGE_REQUEST_CLASSIFICATIONS)}",
            name="ck_change_requests_classification",
        ),
        CheckConstraint(
            f"state IN {sql_in_list(CHANGE_REQUEST_STATES)}", name="ck_change_requests_state"
        ),
        CheckConstraint(
            "jsonb_typeof(payload) = 'object'", name="ck_change_requests_payload_object"
        ),
        CheckConstraint("base_revision >= 0", name="ck_change_requests_base_revision"),
        CheckConstraint(
            "expires_at > created_at", name="ck_change_requests_expires_after_created"
        ),
        CheckConstraint(
            "(state = 'pending') = (closed_at IS NULL)",
            name="ck_change_requests_closed_when_not_pending",
        ),
        CheckConstraint(
            "decided_by_user_id IS NULL OR state IN ('applied', 'rejected')",
            name="ck_change_requests_decider_only_when_decided",
        ),
        CheckConstraint(
            "justification IS NULL OR btrim(justification) <> ''",
            name="ck_change_requests_justification_not_blank",
        ),
        Index(
            "uq_change_requests_one_pending",
            "target_kind",
            "target_id",
            "target_key",
            unique=True,
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_change_requests_group_state", "group_id", "state"),
        Index("ix_change_requests_organization_state", "organization_id", "state"),
        Index(
            "ix_change_requests_pending_expires_at",
            "expires_at",
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_change_requests_requested_by_user_id", "requested_by_user_id"),
        Index("ix_change_requests_decided_by_user_id", "decided_by_user_id"),
    )


__all__ = [
    "CHANGE_REQUEST_CLASSIFICATIONS",
    "CHANGE_REQUEST_DECIDED_STATES",
    "CHANGE_REQUEST_STATES",
    "CHANGE_REQUEST_TARGET_KINDS",
    "ChangeRequest",
]
