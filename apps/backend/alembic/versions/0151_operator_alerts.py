# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""operator_alert_states, operator_alert_notices and the operator_alert kind

Revision ID: 0151
Revises: 0150
Create Date: 2026-12-27

Kind: schema (two tables, one enum value)
Forward-only: yes

What:
  - ``operator_alert_states``: one row per watched thing (a volume, the daily
    backup, the audit export, a beat entry), with since when it has been bad
    or good and what was last told about it.
  - ``operator_alert_notices``: the notices to send, and when they were sent.
  - ``notification_kind`` gets ``operator_alert``.
  - GRANT SELECT, INSERT, UPDATE, DELETE on both tables to ``trustedoss_app``:
    the check rewrites its state every run and removes rows of things that are
    no longer watched. 0014's default privileges give SELECT and INSERT only.

Why:
  Super admins are told when a disk fills up, a backup does not finish, the
  audit export stops or a scheduled task is late, without opening a page.

Notes:
  - Both tables start empty and hold a few dozen rows.
  - ``ADD VALUE`` runs inside the revision's transaction, as in 0137. No
    revision of the same upgrade may write the value.
  - An API of the previous release cannot read a notification of the new kind:
    the list of an account that has one fails until the release is back.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0151"
down_revision: str | None = "0150"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'operator_alert'")
    moment = sa.DateTime(timezone=True)
    op.create_table(
        "operator_alert_states",
        sa.Column("subject", sa.String(160), primary_key=True),
        sa.Column("bad_since", moment, nullable=True),
        sa.Column("critical_since", moment, nullable=True),
        sa.Column("good_since", moment, nullable=True),
        sa.Column("notified_severity", sa.String(16), nullable=True),
        sa.Column("notified_at", moment, nullable=True),
        sa.Column("last_checked_at", moment, nullable=False),
        sa.Column("restore_checked_at", moment, nullable=False),
        sa.CheckConstraint(
            "notified_severity IS NULL OR notified_severity IN ('warning', 'critical')",
            name="ck_operator_alert_states_severity",
        ),
        sa.CheckConstraint(
            "(notified_severity IS NULL) = (notified_at IS NULL)",
            name="ck_operator_alert_states_notified",
        ),
    )
    op.create_table(
        "operator_alert_notices",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("alert_group", sa.String(16), nullable=False),
        sa.Column("event", sa.String(16), nullable=False),
        sa.Column("severity", sa.String(16), nullable=True),
        sa.Column("subjects", postgresql.JSONB(), nullable=False),
        sa.Column(
            "told_before",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("message_key", sa.String(64), nullable=False),
        sa.Column("params", postgresql.JSONB(), nullable=False),
        sa.Column("opens_ticket", sa.Boolean(), nullable=False),
        sa.Column("created_at", moment, nullable=False),
        sa.Column("first_queued_at", moment, nullable=True),
        sa.Column("sent_at", moment, nullable=True),
        sa.CheckConstraint(
            "alert_group IN ('disk', 'backup', 'audit_export', 'tasks')",
            name="ck_operator_alert_notices_group",
        ),
        sa.CheckConstraint(
            "event IN ('problem', 'recovered')", name="ck_operator_alert_notices_event"
        ),
        sa.CheckConstraint(
            "severity IS NULL OR severity IN ('warning', 'critical')",
            name="ck_operator_alert_notices_severity",
        ),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON operator_alert_states, operator_alert_notices TO trustedoss_app;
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
