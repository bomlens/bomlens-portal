"""scans: follow-up scans for a newer pinned commit, and the ref tip of a pinned scan (stage 4)

Revision ID: 0127
Revises: 0126
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-06 (PR #851 review, item 5 and re-review M)
Kind: schema (one new table, one nullable column; no data migration)
Forward-only: yes

What:
  - ``scan_followups``: ``id`` UUID PK, ``project_id`` UUID NOT NULL FK
    ``projects(id)`` ON DELETE CASCADE, ``ref`` VARCHAR(255) NULL (the
    normalized ref, as ``scans.ref``), ``commit_sha`` VARCHAR(64) NOT NULL,
    ``scan_metadata`` JSONB NOT NULL, ``created_at``/``updated_at``
    TIMESTAMPTZ NOT NULL DEFAULT now().
  - ``uq_scan_followups_project_ref`` UNIQUE (project_id, ref) NULLS NOT
    DISTINCT: at most one pending follow-up per ref, the same grouping as
    ``ix_scans_project_active``.
  - ``ck_scan_followups_commit_sha``: full lowercase hex, 40 or 64 digits,
    the shape of ``scans.requested_sha``.
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app``.
  - ``scans.ref_tip_sha`` VARCHAR(64) NULL with ``ck_scans_ref_tip_sha``
    (full lowercase hex, added NOT VALID like 0126's checks): for a pinned
    scan, the tip of its ref the commit was proven an ancestor of.

Why:
  - With ``COMMIT_PINNED_SCANS_ENABLED`` on, a push of commit B while a scan
    pinned to commit A runs on the same ref ended as ``skipped_active_scan``
    and B never got a verdict. The delivery now leaves a row here (a later
    delivery replaces its commit: the newest wins) and
    ``tasks.scan_followup`` starts the scan when the ref is free.
  - A pinned scan of an older commit of a ref is that commit's result, but
    it must not replace the ref's current result. The worker records the tip
    it checked against, and only a pinned scan whose commit is that tip
    supersedes earlier scans of the ref.

Notes:
  - The new table takes no lock on an existing table beyond the short one
    the foreign key takes on ``projects``. The column is added without a
    default (no rewrite) and its CHECK NOT VALID (no scan under the lock),
    as in 0126; existing rows read NULL and never supersede differently.
    ``lock_timeout`` is 10 seconds, as in 0125 and 0126.
  - DELETE is granted because the task removes a row once its scan starts
    (0014's default privileges give SELECT and INSERT only).
  - With the switch off nothing writes here; the table stays empty.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0127"
down_revision: str | None = "0126"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SHA = "^([0-9a-f]{40}|[0-9a-f]{64})$"


def _grant() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON scan_followups TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.create_table(
        "scan_followups",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE", name="fk_scan_followups_project_id"),
            nullable=False,
        ),
        sa.Column("ref", sa.String(255), nullable=True),
        sa.Column("commit_sha", sa.String(64), nullable=False),
        sa.Column("scan_metadata", postgresql.JSONB(), nullable=False),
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
        sa.UniqueConstraint(
            "project_id",
            "ref",
            name="uq_scan_followups_project_ref",
            postgresql_nulls_not_distinct=True,
        ),
        sa.CheckConstraint(f"commit_sha ~ '{_SHA}'", name="ck_scan_followups_commit_sha"),
    )
    _grant()
    op.add_column("scans", sa.Column("ref_tip_sha", sa.String(64), nullable=True))
    # Frozen constant pattern; no outside input.
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(
        "ALTER TABLE scans ADD CONSTRAINT ck_scans_ref_tip_sha"
        f" CHECK (ref_tip_sha IS NULL OR ref_tip_sha ~ '{_SHA}') NOT VALID"
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
