# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""sign_in_failure_counts: failed sign-ins per hour

Revision ID: 0152
Revises: 0151
Create Date: 2026-12-27

Kind: schema (one table)
Forward-only: yes

What:
  - ``sign_in_failure_counts``: per hour (UTC) one row with all failed
    sign-ins, one per client address and one per account, as counts by how the
    attempt ended.
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app``: the API process
    adds to its rows and removes the smallest of an hour, and retention deletes
    old ones. 0014's default privileges give SELECT and INSERT only.

Why:
  Super admins see whether failed sign-ins went up, where they come from and
  which accounts they are aimed at.

Notes:
  - The table starts empty. An hour that has ended has at most 1,001 rows and
    rows are kept 90 days, so it stays under about 2.2 million rows.
  - ``user_id`` cascades: deleting an account removes its rows. The totals of
    those hours keep the attempts.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0152"
down_revision: str | None = "0151"
branch_labels: str | None = None
depends_on: str | None = None

_COUNTS = (
    "wrong_password_count",
    "wrong_code_count",
    "account_paused_count",
    "rate_limited_count",
    "unknown_account_count",
    "unresolved_account_count",
)


def upgrade() -> None:
    # The foreign key locks ``users`` for a moment.
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.create_table(
        "sign_in_failure_counts",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("address", postgresql.INET(), nullable=True),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=True,
        ),
        *(
            sa.Column(name, sa.Integer(), nullable=False, server_default=sa.text("0"))
            for name in _COUNTS
        ),
        sa.CheckConstraint(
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
        sa.CheckConstraint(
            "LEAST(wrong_password_count, wrong_code_count, account_paused_count,"
            " rate_limited_count, unknown_account_count, unresolved_account_count) >= 0",
            name="ck_sign_in_failure_counts_not_negative",
        ),
        sa.CheckConstraint(
            "date_trunc('hour', bucket_start AT TIME ZONE 'UTC') = bucket_start AT TIME ZONE 'UTC'",
            name="ck_sign_in_failure_counts_bucket_hour",
        ),
        sa.UniqueConstraint(
            "bucket_start",
            "kind",
            "address",
            "user_id",
            name="uq_sign_in_failure_counts_bucket",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(
        "ix_sign_in_failure_counts_user_id",
        "sign_in_failure_counts",
        ["user_id"],
        postgresql_where=sa.text("user_id IS NOT NULL"),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON sign_in_failure_counts TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
