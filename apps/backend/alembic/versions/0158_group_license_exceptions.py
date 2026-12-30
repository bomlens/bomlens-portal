# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""group_license_exceptions

Revision ID: 0158
Revises: 0157
Create Date: 2026-12-30

Kind: schema (one table)
Forward-only: yes

What:
  - ``group_license_exceptions``: license exceptions of a group that has no
    license policy of its own. The group stays under the policy above it.
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app``. 0014's default
    privileges give SELECT and INSERT only.

Notes:
  - The table starts empty. Exceptions in ``license_policies`` stay there.
  - The previous release does not read the table: while both run, it judges a
    group without the exceptions added here, by the same policy as the new one.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0158"
down_revision: str | None = "0157"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    moment = sa.DateTime(timezone=True)
    key = postgresql.UUID(as_uuid=True)
    now = sa.text("now()")
    op.create_table(
        "group_license_exceptions",
        sa.Column("id", key, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("group_id", key, sa.ForeignKey("groups.id", ondelete="CASCADE"), nullable=False),
        sa.Column("spdx_id", sa.String(128), nullable=False),
        sa.Column("component_purl", sa.String(1024), nullable=True),
        sa.Column("reason", sa.String(1000), nullable=False),
        sa.Column("expires_at", moment, nullable=True),
        sa.Column("time_limited", sa.Boolean(), nullable=False),
        sa.Column(
            "created_by_user_id",
            key,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", moment, nullable=False, server_default=now),
        sa.Column("updated_at", moment, nullable=False, server_default=now),
        sa.UniqueConstraint(
            "group_id",
            "spdx_id",
            "component_purl",
            name="uq_group_license_exceptions_target",
            postgresql_nulls_not_distinct=True,
        ),
        sa.CheckConstraint(
            "expires_at IS NOT NULL OR NOT time_limited",
            name="ck_group_license_exceptions_time_limited",
        ),
    )
    op.create_index(
        "ix_group_license_exceptions_created_by_user_id",
        "group_license_exceptions",
        ["created_by_user_id"],
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON group_license_exceptions
                    TO trustedoss_app;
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
