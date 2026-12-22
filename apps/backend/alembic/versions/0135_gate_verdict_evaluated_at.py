"""gate_verdicts: when a head verdict was last re-evaluated

Revision ID: 0135
Revises: 0134
Create Date: 2026-12-20

Phase: DevSecOps stage 4, unit 4-13 (G5-4)
Kind: schema (one nullable column on gate_verdicts; no data migration)
Forward-only: yes

What:
  - ``evaluated_at TIMESTAMPTZ NULL``: when the re-evaluation last found the
    verdict's result unchanged. NULL means "not since it was written", read
    as ``created_at``.

Why:
  The safety net beat re-evaluates the open head verdicts whose result was
  computed longest ago, a batch at a time. Without a time of its own a head
  whose result did not change would come first again on every run and the
  heads after it would never be reached.

Notes:
  - A nullable column with no default is a catalogue change; no table
    rewrite and no backfill.
  - The column is stamped with a Core UPDATE, outside the audit listener: it
    records that a check ran, not a decision.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "0135"
down_revision: str | None = "0134"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "gate_verdicts", sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
