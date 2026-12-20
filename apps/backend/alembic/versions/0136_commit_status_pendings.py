"""commit_status_pendings, hook receipts, gate_verdicts.authorship_checked_at, a kind

Revision ID: 0136
Revises: 0135
Create Date: 2026-12-20

Phase: DevSecOps stage 4, unit 4-14 (G5-5)
Kind: schema (two new tables, one nullable column, one enum value; no data migration)
Forward-only: yes

What:
  - ``commit_status_pendings``: the ``pending`` status the portal owes one
    pipeline of one commit under the project's status name. The Pipeline
    Hook of a token host and the ``pull_request`` event of an app
    installation write it; a worker posts it. Unique on
    ``(project_id, commit_sha, status_name, COALESCE(pipeline_id, 0))``: one
    pending per head. Goes with its project (CASCADE).
  - ``commit_status_hook_receipts``: when a verified pending webhook last
    reached the portal, per project and receiver, so an admin can see that
    a host stopped sending (a host disables a webhook that keeps failing).
  - ``gate_verdicts.authorship_checked_at TIMESTAMPTZ NULL``: when forgery
    detection last read the host's statuses of a head verdict.
  - ``notification_kind`` gets ``commit_status_forged``: the project's team
    admins are told when an account other than the portal's wrote a status
    under the project's name.

Why:
  A host merges when every status it shows passed. A pipeline whose CI job
  was removed never asks for a verdict, so nothing of ours shows and the
  change merges; a developer can also post a status under our name. The
  pending closes the first; reading the statuses' authors finds the second.

Notes:
  - Additive only: new tables, a nullable column without default (a
    catalogue change, no rewrite) and an enum value.
  - ADD VALUE runs in an autocommit block with its own lock_timeout, as in
    0122.
  - GRANT SELECT, INSERT, UPDATE, DELETE on both new tables to
    ``trustedoss_app`` (rows are updated by the worker or upserted by the
    receivers, removed by retention and with their project).
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0136"
down_revision: str | None = "0135"
branch_labels: str | None = None
depends_on: str | None = None

# Frozen here: later changes to the model tuples need a migration of their own.
_SOURCES = ("gitlab_pipeline_hook", "github_pull_request")
_STATES = ("queued", "posted", "skipped", "failed", "unknown")
_REASONS = (
    "verdict_exists",
    "status_on_host",
    "not_enabled",
    "no_connection",
    "host_unauthorized",
    "host_not_found",
    "host_unavailable",
    "host_refused",
    "host_timeout",
    "credential_unavailable",
    "observe_only",
    "name_changed",
    "other_target",
    "status_canceled",
    "verdict_carried",
    "pipeline_mismatch",
)
_COMMIT_SHA_PATTERN = "^([0-9a-f]{40}|[0-9a-f]{64})$"
_STATUS_NAME_PATTERN = "^bomlens-portal/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$"


def _in(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def _create_pendings() -> None:
    op.create_table(
        "commit_status_pendings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("commit_sha", sa.String(64), nullable=False),
        sa.Column("status_name", sa.String(255), nullable=False),
        sa.Column("pipeline_id", sa.BigInteger(), nullable=True),
        sa.Column("source", sa.String(24), nullable=False),
        sa.Column(
            "delivery_state", sa.String(16), nullable=False, server_default=sa.text("'queued'")
        ),
        sa.Column("delivery_reason", sa.String(32), nullable=True),
        sa.Column("delivery_attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("poster_user_id", sa.String(64), nullable=True),
        sa.Column("posted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("authorship_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        # The patterns and value lists below are constants of this file.
        sa.CheckConstraint(
            f"commit_sha ~ '{_COMMIT_SHA_PATTERN}'", name="ck_commit_status_pendings_commit_sha"
        ),
        sa.CheckConstraint(
            f"status_name ~ '{_STATUS_NAME_PATTERN}'",
            name="ck_commit_status_pendings_status_name",
        ),
        sa.CheckConstraint(
            "pipeline_id IS NULL OR pipeline_id > 0", name="ck_commit_status_pendings_pipeline_id"
        ),
        sa.CheckConstraint(f"source IN {_in(_SOURCES)}", name="ck_commit_status_pendings_source"),
        sa.CheckConstraint(
            f"delivery_state IN {_in(_STATES)}", name="ck_commit_status_pendings_delivery_state"
        ),
        sa.CheckConstraint(
            f"delivery_reason IS NULL OR delivery_reason IN {_in(_REASONS)}",
            name="ck_commit_status_pendings_delivery_reason",
        ),
        sa.CheckConstraint(
            "delivery_attempts >= 0", name="ck_commit_status_pendings_delivery_attempts"
        ),
    )
    op.create_index(
        "uq_commit_status_pendings_head",
        "commit_status_pendings",
        ["project_id", "commit_sha", "status_name", sa.text("COALESCE(pipeline_id, 0)")],
        unique=True,
    )
    op.create_index(
        "ix_commit_status_pendings_state",
        "commit_status_pendings",
        ["delivery_state", "attempted_at"],
    )
    op.create_index(
        "ix_commit_status_pendings_created_at", "commit_status_pendings", ["created_at"]
    )


def _create_receipts() -> None:
    op.create_table(
        "commit_status_hook_receipts",
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("source", sa.String(24), primary_key=True),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            f"source IN {_in(_SOURCES)}", name="ck_commit_status_hook_receipts_source"
        ),
    )


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON commit_status_pendings TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON commit_status_hook_receipts TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    with op.get_context().autocommit_block():
        # ADD VALUE takes a lock on the type and runs outside the revision's
        # transaction, so it gets its own (session) lock_timeout; the RESET
        # at the end clears it.
        op.execute("SET lock_timeout = '10s'")
        op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'commit_status_forged'")
    # Fail fast rather than queue behind a running worker.
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "gate_verdicts",
        sa.Column("authorship_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    _create_pendings()
    _create_receipts()
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
