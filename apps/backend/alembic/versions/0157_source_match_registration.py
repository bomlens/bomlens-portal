# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""source_match_registrations, source_match_projects and three CHECK values

Revision ID: 0157
Revises: 0156
Create Date: 2026-12-30

Kind: schema (two tables and three CHECK constraints replaced)
Forward-only: yes

What:
  - ``source_match_registrations``: the match service of the deployment, one row
    per generation and at most one live.
  - ``source_match_projects``: a project's choice in a generation.
  - ``ck_change_requests_target_kind`` allows ``source_match`` besides the seven
    kinds of 0129: releasing the evidence a match left.
  - ``ck_source_match_results_reason`` allows ``no_time_left`` for ``unverified``
    besides the reasons of 0156.
  - ``ck_operator_alert_notices_group`` allows ``source_match`` besides the groups
    of 0151, for a match service that is paused.
  - GRANT SELECT, INSERT, UPDATE on the tables to ``trustedoss_app``, and DELETE
    on the second. 0014's default privileges give SELECT and INSERT only.

Notes:
  - The tables start empty and the previous release does not read them.
  - The CHECKs are added NOT VALID and validated afterwards, as in 0129;
    ``lock_timeout`` is 10 seconds.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0157"
down_revision: str | None = "0156"
branch_labels: str | None = None
depends_on: str | None = None

# Frozen with this revision; a change is a new revision replacing the CHECK.
_TARGET_KINDS = (
    "check_policy",
    "gate_policy",
    "not_applicable",
    "baseline_key",
    "org_setting",
    "service_attribute",
    "service_link",
    "source_match",
)

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_change_requests_target_kind": _TARGET_KINDS,
}

_REASONS = (
    "(status = 'verified' AND reason IS NULL)"
    " OR (status = 'unverified' AND reason IS NOT NULL AND reason IN"
    " ('service_unavailable', 'merge_failed', 'no_result', 'precheck_failed',"
    " 'paused_after_failures', 'timed_out', 'carry_failed', 'evidence_too_large',"
    " 'no_time_left'))"
    " OR (status = 'withdrawn' AND reason IS NOT NULL AND reason IN"
    " ('project_disabled', 'registration_disabled', 'registration_deleted'))"
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    moment = sa.DateTime(timezone=True)
    key = postgresql.UUID(as_uuid=True)
    new_id = sa.text("gen_random_uuid()")
    now = sa.text("now()")

    op.create_table(
        "source_match_registrations",
        sa.Column("id", key, primary_key=True, server_default=new_id),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("url", sa.String(1024), nullable=False),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("api_key_encrypted", sa.Text(), nullable=True),
        sa.Column("secret_name", sa.String(253), nullable=True),
        sa.Column("secret_has_key", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("apply_to", sa.String(16), nullable=False, server_default=sa.text("'selected'")),
        sa.Column(
            "agreed_by_user_id",
            key,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("agreed_at", moment, nullable=False),
        sa.Column("created_at", moment, nullable=False, server_default=now),
        sa.Column("updated_at", moment, nullable=False, server_default=now),
        sa.Column("deleted_at", moment, nullable=True),
        sa.UniqueConstraint("generation", name="uq_source_match_registrations_generation"),
        sa.CheckConstraint(
            "generation > 0 AND revision > 0", name="ck_source_match_registrations_numbers"
        ),
        sa.CheckConstraint(
            "apply_to IN ('selected', 'all')", name="ck_source_match_registrations_apply_to"
        ),
        sa.CheckConstraint(
            "secret_name IS NULL OR api_key_encrypted IS NULL",
            name="ck_source_match_registrations_one_credential",
        ),
        sa.CheckConstraint(
            "secret_name IS NOT NULL OR NOT secret_has_key",
            name="ck_source_match_registrations_secret_key",
        ),
        sa.CheckConstraint(
            "deleted_at IS NULL OR (api_key_encrypted IS NULL AND NOT enabled)",
            name="ck_source_match_registrations_closed",
        ),
    )
    op.create_index(
        "uq_source_match_registrations_one_live",
        "source_match_registrations",
        [sa.text("(deleted_at IS NULL)")],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "ix_source_match_registrations_agreed_by_user_id",
        "source_match_registrations",
        ["agreed_by_user_id"],
    )
    op.create_table(
        "source_match_projects",
        sa.Column("id", key, primary_key=True, server_default=new_id),
        sa.Column(
            "project_id", key, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "generation",
            sa.Integer(),
            sa.ForeignKey("source_match_registrations.generation"),
            nullable=False,
        ),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("confirmed_branch", sa.String(255), nullable=True),
        sa.Column(
            "changed_by_user_id",
            key,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", moment, nullable=False, server_default=now),
        sa.Column("updated_at", moment, nullable=False, server_default=now),
        sa.UniqueConstraint(
            "project_id", "generation", name="uq_source_match_projects_project_generation"
        ),
        sa.CheckConstraint(
            "state IN ('enabled', 'excluded')", name="ck_source_match_projects_state"
        ),
        sa.CheckConstraint(
            "state <> 'enabled' OR confirmed_branch IS NOT NULL",
            name="ck_source_match_projects_branch",
        ),
        sa.CheckConstraint("revision > 0", name="ck_source_match_projects_revision"),
    )
    op.create_index("ix_source_match_projects_generation", "source_match_projects", ["generation"])
    op.create_index(
        "ix_source_match_projects_changed_by_user_id",
        "source_match_projects",
        ["changed_by_user_id"],
    )

    kinds = ", ".join(f"'{kind}'" for kind in _TARGET_KINDS)
    for table, name, condition in (
        ("change_requests", "ck_change_requests_target_kind", f"target_kind IN ({kinds})"),
        ("source_match_results", "ck_source_match_results_reason", _REASONS),
        (
            "operator_alert_notices",
            "ck_operator_alert_notices_group",
            "alert_group IN ('disk', 'backup', 'audit_export', 'tasks', 'source_match')",
        ),
    ):
        # Built from the frozen constants above, with no outside input.
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {table} DROP CONSTRAINT {name}")
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({condition}) NOT VALID")
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {table} VALIDATE CONSTRAINT {name}")

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE ON source_match_registrations TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE, DELETE ON source_match_projects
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
