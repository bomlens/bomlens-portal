# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Per-gate policy rows (stage 4-04, migration 0121).

One row says how one gate (``check_type``) is enforced for an organization
(``group_id IS NULL``) or for one group within it. The SCA-only conditions of
``gate_policies`` stay where they are (decision D4-2); this table holds the
fields every gate shares (``block_priority`` since unit 4-23).

Every policy column is nullable, and NULL means "not decided here, inherit",
as in ``gate_policies``. ``services.security_check_policy`` resolves a
project's effective values: the nearest group that decided a field wins, and
the organization's value is then a floor the group value cannot go below
(D4-5). With no rows at all, SCA resolves to what the build gate does today
and every other gate to observe (D4-12).

A group row's organization is its group's: the composite FK to
``groups (id, organization_id)`` (unique index from 0119) refuses a row that
names a group of another organization. With ``group_id`` NULL the FK does
not apply (MATCH SIMPLE), which is the organization row.

Writes are audited by the ORM flush listener (``core.audit``); nothing
writes the table before unit 4-05a.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import (
    CHECK_POLICY_BLOCK_PRIORITY_VALUES,
    CHECK_POLICY_BLOCK_SEVERITY_VALUES,
    CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
    CHECK_POLICY_MISSING_RUN_MODE_VALUES,
    CHECK_TYPE_VALUES,
    sql_in_list,
)

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {column} IN {sql_in_list(values)}"


class SecurityCheckPolicy(Base):
    """How one gate is enforced for an organization, or for a group in it."""

    __tablename__ = "security_check_policies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    #: NULL is the organization row; otherwise that group's row.
    group_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    block_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    enforcement_mode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    missing_run_mode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: The stored finding priority at or above which a finding also counts
    #: (unit 4-23, migration 0138). NULL is "not decided here", and with no
    #: row deciding it the gate has no priority threshold.
    block_priority: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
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
            name="fk_security_check_policies_group",
        ),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES),
            name="ck_security_check_policies_check_type",
        ),
        CheckConstraint(
            _nullable_in("block_severity", CHECK_POLICY_BLOCK_SEVERITY_VALUES),
            name="ck_security_check_policies_block_severity",
        ),
        CheckConstraint(
            _nullable_in("enforcement_mode", CHECK_POLICY_ENFORCEMENT_MODE_VALUES),
            name="ck_security_check_policies_enforcement_mode",
        ),
        CheckConstraint(
            _nullable_in("missing_run_mode", CHECK_POLICY_MISSING_RUN_MODE_VALUES),
            name="ck_security_check_policies_missing_run_mode",
        ),
        CheckConstraint(
            _nullable_in("block_priority", CHECK_POLICY_BLOCK_PRIORITY_VALUES),
            name="ck_security_check_policies_block_priority",
        ),
        UniqueConstraint(
            "organization_id",
            "group_id",
            "check_type",
            name="uq_security_check_policies_org_group_check",
        ),
        # Postgres treats NULLs as distinct, so the constraint above does not
        # stop two organization rows for one gate. This does.
        Index(
            "uq_security_check_policies_org_default",
            "organization_id",
            "check_type",
            unique=True,
            postgresql_where=text("group_id IS NULL"),
        ),
        Index("ix_security_check_policies_group_id", "group_id"),
        Index("ix_security_check_policies_created_by_user_id", "created_by_user_id"),
    )


__all__ = ["SecurityCheckPolicy"]
