"""gate_verdicts.reevaluation_note and window_started_at, two exception notification kinds

Revision ID: 0137
Revises: 0136
Create Date: 2026-12-21

Phase: DevSecOps stage 4, unit 4-22a (flow check fixes)
Kind: schema (two nullable columns, one CHECK, two enum values; no data migration)
Forward-only: yes

What:
  - ``gate_verdicts.reevaluation_note VARCHAR(32) NULL``: why the last
    re-evaluation of a head did not judge it again (``scan_commit_changed``:
    the scan it was judged on no longer records its commit;
    ``scan_appeared``: a scan of the commit appeared after a verdict judged
    without one; ``status_name_moved``: the project posts under another
    name). NULL when the last re-evaluation judged it, or none ran.
  - ``gate_verdicts.window_started_at TIMESTAMPTZ NULL``: when the repost
    window of the verdict started, for a verdict that replaced one whose
    counts alone changed. NULL reads as ``created_at``, so every existing
    row keeps the window it has.
  - ``notification_kind`` gets ``exception_requested`` (the people who can
    decide a finding exception are told it waits) and
    ``exception_decided`` (its requester is told it was approved or
    rejected).

Why:
  The flow check saw a re-evaluation after an approval change nothing on the
  verdict but its time, so the verdict page kept the old result with no word
  on why. And nobody was told an exception waited for them. A verdict stored
  because only its counts changed restarted the window, so a commit whose
  counts keep changing would hold its scan and never close.

Notes:
  - Nullable columns with no default and a CHECK that holds for NULL are a
    catalogue change and a scan of no rows; no table rewrite.
  - ``ADD VALUE`` runs inside the revision's transaction (PostgreSQL 12 and
    later allow it), so the run keeps the migration lock of ``alembic/env.py``;
    an autocommit block would commit and drop it. The new values cannot be
    used before that transaction commits: no revision of the same upgrade may
    write them (``tests/unit/test_migrations_keep_the_lock.py``).
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "0137"
down_revision: str | None = "0136"
branch_labels: str | None = None
depends_on: str | None = None

_NOTES = ("scan_commit_changed", "scan_appeared", "status_name_moved")


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'exception_requested'")
    op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'exception_decided'")
    op.add_column("gate_verdicts", sa.Column("reevaluation_note", sa.String(32), nullable=True))
    op.add_column(
        "gate_verdicts",
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=True),
    )
    listed = ", ".join(f"'{note}'" for note in _NOTES)
    op.create_check_constraint(
        "ck_gate_verdicts_reevaluation_note",
        "gate_verdicts",
        f"reevaluation_note IS NULL OR reevaluation_note IN ({listed})",
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
