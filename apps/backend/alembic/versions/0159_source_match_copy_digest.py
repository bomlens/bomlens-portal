# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""source_match_results: the digest and size of the copy a scan is judged on

Revision ID: 0159
Revises: 0158
Create Date: 2026-12-30

Kind: schema (three columns and one CHECK constraint)
Forward-only: yes

What:
  - ``copy_sha256`` and ``copy_count``: of the earlier evidence a finished scan
    is judged on. Both NULL without any.
  - ``copy_released``: somebody released it, and the scan is not judged on it.
  - ``ck_source_match_results_copy``: both or neither, at least one item, and
    nothing released where there is none.

Notes:
  - No release has written to the table yet, so there is nothing to fill in.
  - The CHECK is added NOT VALID and validated afterwards, as in 0157;
    ``lock_timeout`` is 10 seconds.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "0159"
down_revision: str | None = "0158"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column("source_match_results", sa.Column("copy_sha256", sa.String(64), nullable=True))
    op.add_column("source_match_results", sa.Column("copy_count", sa.Integer(), nullable=True))
    op.add_column(
        "source_match_results",
        sa.Column("copy_released", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.execute(
        "ALTER TABLE source_match_results ADD CONSTRAINT ck_source_match_results_copy CHECK ("
        "(copy_sha256 IS NULL AND copy_count IS NULL AND NOT copy_released) OR"
        " (copy_sha256 IS NOT NULL AND copy_count IS NOT NULL AND copy_count > 0)"
        ") NOT VALID"
    )
    op.execute("ALTER TABLE source_match_results VALIDATE CONSTRAINT ck_source_match_results_copy")
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
