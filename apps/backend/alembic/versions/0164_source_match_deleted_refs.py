# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""source_match_deleted_refs

Revision ID: 0164
Revises: 0163
Create Date: 2027-01-01

Kind: schema (one table)
Forward-only: yes

What:
  - ``source_match_deleted_refs``: when the code host last said that a ref was
    deleted, for the refs of a project that were scanned.
  - GRANT to ``trustedoss_app``: UPDATE and DELETE on it. 0014's default privileges
    give SELECT and INSERT.

Notes:
  - A new table. It starts empty, and the previous release does not read it.
    ``lock_timeout`` is 10 seconds, for the lock the foreign key takes on
    ``projects``.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0164"
down_revision: str | None = "0163"
branch_labels: str | None = None
depends_on: str | None = None

# Frozen with this revision; a change is a new revision replacing the CHECK.
_ORIGINS = "origin IN ('branch', 'other_ref', 'upload', 'fallback', 'unreadable')"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.create_table(
        "source_match_deleted_refs",
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("ref", sa.String(255), primary_key=True),
        sa.Column("origin", sa.String(16), primary_key=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(_ORIGINS, name="ck_source_match_deleted_refs_origin"),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON source_match_deleted_refs TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
