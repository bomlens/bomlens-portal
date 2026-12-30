# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""source_match_results, source_match_evidence and source_match_reviews

Revision ID: 0156
Revises: 0155
Create Date: 2026-12-30

Kind: schema (three tables)
Forward-only: yes

What:
  - ``source_match_results``: one row per scan with a source match.
  - ``source_match_evidence``: per project, ref and origin (a branch, an upload
    and so on), the components of the last confirmed match. Scans of one origin
    without a ref share a row (NULLS NOT DISTINCT).
  - ``source_match_reviews``: the engine files kept for a review.
  - GRANT SELECT, INSERT, UPDATE, DELETE on them to ``trustedoss_app``. 0014's
    default privileges give SELECT and INSERT only.

Notes:
  - The tables start empty, and no existing table changes. Nothing writes to
    them until a scan is matched, and the previous release does not read them.
  - Creating the foreign keys locks ``scans`` and ``projects`` against writes
    for a moment; ``lock_timeout`` is 10 seconds, as in 0151.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0156"
down_revision: str | None = "0155"
branch_labels: str | None = None
depends_on: str | None = None


_ORIGINS = "origin IN ('branch', 'other_ref', 'upload', 'fallback', 'unreadable')"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    moment = sa.DateTime(timezone=True)
    key = postgresql.UUID(as_uuid=True)
    new_id = sa.text("gen_random_uuid()")
    now = sa.text("now()")

    op.create_table(
        "source_match_results",
        sa.Column(
            "scan_id", key, sa.ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(32), nullable=True),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("included_count", sa.Integer(), nullable=True),
        sa.Column("review_count", sa.Integer(), nullable=True),
        sa.Column("evidence", postgresql.JSONB(), nullable=True),
        sa.Column("created_at", moment, nullable=False, server_default=now),
        sa.CheckConstraint(
            "status IN ('verified', 'unverified', 'withdrawn')",
            name="ck_source_match_results_status",
        ),
        sa.CheckConstraint(
            "(status = 'verified' AND reason IS NULL)"
            " OR (status = 'unverified' AND reason IS NOT NULL AND reason IN"
            " ('service_unavailable', 'merge_failed', 'no_result', 'precheck_failed',"
            " 'paused_after_failures', 'timed_out', 'carry_failed', 'evidence_too_large'))"
            " OR (status = 'withdrawn' AND reason IS NOT NULL AND reason IN"
            " ('project_disabled', 'registration_disabled', 'registration_deleted'))",
            name="ck_source_match_results_reason",
        ),
    )
    op.create_table(
        "source_match_evidence",
        sa.Column("id", key, primary_key=True, server_default=new_id),
        sa.Column(
            "project_id", key, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("ref", sa.String(255), nullable=True),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("components", postgresql.JSONB(), nullable=False),
        sa.Column("scan_id", key, nullable=False),
        sa.Column("scan_created_at", moment, nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default=sa.text("'active'")),
        sa.Column("updated_at", moment, nullable=False, server_default=now),
        sa.CheckConstraint(
            "state IN ('active', 'release_pending')", name="ck_source_match_evidence_state"
        ),
        sa.CheckConstraint(_ORIGINS, name="ck_source_match_evidence_origin"),
    )
    op.create_index(
        "uq_source_match_evidence_project_ref_origin",
        "source_match_evidence",
        ["project_id", "ref", "origin"],
        unique=True,
        postgresql_nulls_not_distinct=True,
    )
    op.create_index("ix_source_match_evidence_scan_id", "source_match_evidence", ["scan_id"])
    op.create_table(
        "source_match_reviews",
        sa.Column("id", key, primary_key=True, server_default=new_id),
        sa.Column(
            "project_id", key, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("scan_id", key, sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("ref", sa.String(255), nullable=True),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("engine_version", sa.String(200), nullable=True),
        sa.Column("files", postgresql.JSONB(), nullable=False),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", moment, nullable=False, server_default=now),
        sa.Column("expires_at", moment, nullable=True),
        sa.Column("files_deleted_at", moment, nullable=True),
        sa.CheckConstraint(_ORIGINS, name="ck_source_match_reviews_origin"),
    )
    op.create_index(
        "uq_source_match_reviews_scan_id", "source_match_reviews", ["scan_id"], unique=True
    )
    op.create_index(
        "ix_source_match_reviews_project_ref", "source_match_reviews", ["project_id", "ref"]
    )
    op.create_index(
        "ix_source_match_reviews_with_files",
        "source_match_reviews",
        ["expires_at"],
        postgresql_where=sa.text("files_deleted_at IS NULL"),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON source_match_results, source_match_evidence, source_match_reviews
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
