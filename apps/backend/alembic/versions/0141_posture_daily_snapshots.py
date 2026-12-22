"""posture_daily_snapshots (stage 5)

Revision ID: 0141
Revises: 0139
Create Date: 2026-12-22

Phase: DevSecOps stage 5, unit 5-02 (D5-6, D5-7)
Kind: schema (one new empty table; no data migration)
Forward-only: yes

What:
  - ``posture_daily_snapshots``: one row per project per UTC day::

        project_id          UUID NOT NULL   -- no FK
        day                 DATE NOT NULL   -- UTC date of measured_at
        group_id            UUID NOT NULL   -- the project's group that day, no FK
        measured_at         TIMESTAMPTZ NOT NULL
        state               VARCHAR(8)      -- measured, failed
        maturity_level      SMALLINT NULL
        check_states        JSONB NULL      -- {check_type: state}
        open_counts         JSONB NULL      -- {check_type: {severity: n}}
        overdue_counts      JSONB NULL
        held_counts         JSONB NULL
        exception_counts    JSONB NULL
        catalog_version     SMALLINT NULL
        schema_version      SMALLINT NOT NULL
        project_deleted_at  TIMESTAMPTZ NULL

    Primary key ``(project_id, day)``: one row per project and day, and the
    index of a project's history. ``ix_posture_daily_snapshots_day`` serves
    reads of a date range over many projects and the retention prune.
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app``: a failed row
    is replaced by the day's first measured one (UPDATE), the group delete
    writes ``project_deleted_at`` (UPDATE), and the retention beat removes
    old days (DELETE).

Why:
  - Stage 5 units plan (2026-12-21), unit 5-02: the daily open, overdue and
    exception counts and the maturity cannot be rebuilt later, so they are
    recorded from the day the switch is turned on (``POSTURE_SNAPSHOTS_ENABLED``,
    off until 0.31.1, D5-6). Kept 1,095 days by default (D5-7).

Notes:
  - No foreign key on ``project_id`` or ``group_id``: deleting a group
    removes its archived projects, and their rows stay so the organisation's
    past figures do not change (plan section 4). The delete transaction sets
    ``project_deleted_at``.
  - The CHECKs keep a failed row free of values and a measured row complete,
    and ``day`` equal to the UTC date of ``measured_at``.
  - Plain DDL inside the revision's transaction on a new table; no lock on
    any existing table. ``lock_timeout`` is 10 seconds, as in 0131.
  - Audit: listed in ``core.audit._NON_AUDITED_TABLES``. The rows are
    derived values written by a beat, ten thousand a day on a large
    installation; the delete that marks them is audited on ``groups``.
  - Revises 0139: unit 5-01a takes 0140 in parallel and whichever merges
    second is chained after the other.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0141"
down_revision: str | None = "0139"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

T = "posture_daily_snapshots"

# Frozen with this revision; a change is a new revision replacing the CHECK.
_STATES = ("measured", "failed")

#: CHECKs of the new table by name, read by the contract tests.
CHECKS: dict[str, str] = {
    f"ck_{T}_state": "state IN (" + ", ".join(f"'{v}'" for v in _STATES) + ")",
    f"ck_{T}_failed_has_no_values": (
        "state = 'measured' OR (maturity_level IS NULL AND check_states IS NULL "
        "AND open_counts IS NULL AND overdue_counts IS NULL AND held_counts IS NULL "
        "AND exception_counts IS NULL AND catalog_version IS NULL)"
    ),
    f"ck_{T}_measured_has_values": (
        "state = 'failed' OR (check_states IS NOT NULL AND open_counts IS NOT NULL "
        "AND overdue_counts IS NOT NULL AND held_counts IS NOT NULL "
        "AND exception_counts IS NOT NULL AND catalog_version IS NOT NULL)"
    ),
    f"ck_{T}_day_is_utc": "day = (measured_at AT TIME ZONE 'UTC')::date",
}


def _create_table() -> None:
    jsonb = postgresql.JSONB(astext_type=sa.Text())
    op.create_table(
        T,
        sa.Column("project_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("group_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("measured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(8), nullable=False),
        sa.Column("maturity_level", sa.SmallInteger(), nullable=True),
        sa.Column("check_states", jsonb, nullable=True),
        sa.Column("open_counts", jsonb, nullable=True),
        sa.Column("overdue_counts", jsonb, nullable=True),
        sa.Column("held_counts", jsonb, nullable=True),
        sa.Column("exception_counts", jsonb, nullable=True),
        sa.Column("catalog_version", sa.SmallInteger(), nullable=True),
        sa.Column("schema_version", sa.SmallInteger(), nullable=False),
        sa.Column("project_deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("project_id", "day", name=f"pk_{T}"),
        *(sa.CheckConstraint(condition, name=name) for name, condition in CHECKS.items()),
    )
    op.create_index(f"ix_{T}_day", T, ["day"])


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON posture_daily_snapshots
                    TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    _create_table()
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
