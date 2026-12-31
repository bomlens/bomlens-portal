# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The ref a gate verdict was asked for

Revision ID: 0162
Revises: 0161
Create Date: 2026-12-31

Kind: schema (one nullable column)
Forward-only: yes

What:
  - ``gate_verdicts.ref``: the full name of the ref the verdict was asked for
    (``refs/heads/main``), so that a re-evaluation judges the commit for the same
    ref. NULL when none was named, as for every verdict before this revision.

Notes:
  - Adding a nullable column without a default does not rewrite the table;
    ``lock_timeout`` is 10 seconds.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "0162"
down_revision: str | None = "0161"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column("gate_verdicts", sa.Column("ref", sa.String(255), nullable=True))
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
