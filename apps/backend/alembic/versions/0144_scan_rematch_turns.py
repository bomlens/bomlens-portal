# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scan_rematch_turns

Revision ID: 0144
Revises: 0142
Create Date: 2026-12-25

Phase: vulnerability rematch
Kind: schema (two nullable columns, no data migration)
Forward-only: yes

What:
  - ``scans.rematch_attempted_at TIMESTAMPTZ NULL``: when the rematch beat last
    had its turn with the scan, matched or not.
  - ``scans.rematch_skip_reason VARCHAR(64) NULL``: why that turn did not end
    in a match; NULL after one that did.

Why:
  - The beat ordered its queue by ``last_rematched_at``, which only a completed
    match sets. Scans that cannot be matched, or keep failing, stayed first in
    line and could take every place in every batch.

Notes:
  - Adding a nullable column without a default does not rewrite the table.
  - ``lock_timeout`` is 10 seconds, as in 0126.
  - NULL reads as "no turn recorded": the queue then goes by
    ``last_rematched_at``, so nothing is backfilled.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0144"
down_revision = "0142"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "scans", sa.Column("rematch_attempted_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("scans", sa.Column("rematch_skip_reason", sa.String(64), nullable=True))
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
