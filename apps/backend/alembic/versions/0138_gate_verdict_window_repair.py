# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""gate_verdicts.window_started_at for databases that ran an earlier 0137

Revision ID: 0138
Revises: 0137
Create Date: 2026-12-21

Phase: DevSecOps stage 4, unit 4-22a (review fixes)
Kind: schema (repair; nothing to do on a database that runs 0137 as it is now)
Forward-only: yes

What:
  - ``gate_verdicts.window_started_at TIMESTAMPTZ NULL``, only where missing.

Why:
  0137 got this column after development installations had already run it.
  0137 is not in a release, so it holds the column for everyone else; this
  revision gives those installations the same schema.

Notes:
  - ``ADD COLUMN IF NOT EXISTS`` of a nullable column with no default: a
    catalogue change, or nothing.
"""

from __future__ import annotations

from alembic import op

revision: str = "0138"
down_revision: str | None = "0137"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute("ALTER TABLE gate_verdicts ADD COLUMN IF NOT EXISTS window_started_at TIMESTAMPTZ")
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
