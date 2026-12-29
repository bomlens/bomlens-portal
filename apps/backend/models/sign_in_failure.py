# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Failed sign-ins per hour, as counts.

Three kinds of row for one hour (UTC): one ``total``, one ``address`` per
client address and one ``user`` per account. Nothing here says which address
an account's failures came from, and what was typed into the form is not
stored: an attempt on an address that belongs to no account adds to
``unknown_account_count`` and to nothing else.

Rows of an hour are limited (``services.sign_in_failure_store``), the total is
not, so the rows can add up to less than it. ``unresolved_account_count`` are
the attempts whose account was not looked up, because more of them came in at
once than a process keeps.

The one writer is ``services.sign_in_failure_store``.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import INET, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base


def _count() -> Mapped[int]:
    return mapped_column(Integer, nullable=False, server_default=text("0"))


class SignInFailureCount(Base):
    __tablename__ = "sign_in_failure_counts"

    #: Random, so that it orders rows with equal counts without favouring the
    #: ones that came first.
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    #: The hour the attempts failed in, not the one they were saved in.
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    #: An IPv6 address is stored as its /64.
    address: Mapped[str | None] = mapped_column(INET, nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    wrong_password_count: Mapped[int] = _count()
    wrong_code_count: Mapped[int] = _count()
    account_paused_count: Mapped[int] = _count()
    rate_limited_count: Mapped[int] = _count()
    unknown_account_count: Mapped[int] = _count()
    unresolved_account_count: Mapped[int] = _count()

    __table_args__ = (
        CheckConstraint(
            "CASE kind"
            " WHEN 'total' THEN address IS NULL AND user_id IS NULL"
            " WHEN 'address' THEN address IS NOT NULL AND user_id IS NULL"
            " AND unknown_account_count = 0 AND unresolved_account_count = 0"
            " WHEN 'user' THEN address IS NULL AND user_id IS NOT NULL"
            " AND rate_limited_count = 0"
            " AND unknown_account_count = 0 AND unresolved_account_count = 0"
            " ELSE false END",
            name="ck_sign_in_failure_counts_kind",
        ),
        CheckConstraint(
            "LEAST(wrong_password_count, wrong_code_count, account_paused_count,"
            " rate_limited_count, unknown_account_count, unresolved_account_count) >= 0",
            name="ck_sign_in_failure_counts_not_negative",
        ),
        CheckConstraint(
            "date_trunc('hour', bucket_start AT TIME ZONE 'UTC') = bucket_start AT TIME ZONE 'UTC'",
            name="ck_sign_in_failure_counts_bucket_hour",
        ),
        # NULLS NOT DISTINCT: one or both of address and user_id are NULL in
        # every row. Without it the upsert would never find the row to add to.
        UniqueConstraint(
            "bucket_start",
            "kind",
            "address",
            "user_id",
            name="uq_sign_in_failure_counts_bucket",
            postgresql_nulls_not_distinct=True,
        ),
        # For deleting one account's rows.
        Index(
            "ix_sign_in_failure_counts_user_id",
            "user_id",
            postgresql_where=text("user_id IS NOT NULL"),
        ),
    )


__all__ = ["SignInFailureCount"]
