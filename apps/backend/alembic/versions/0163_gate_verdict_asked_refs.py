# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every ref a gate verdict's commit was asked for

Revision ID: 0163
Revises: 0162
Create Date: 2027-01-01

Kind: schema (one nullable column, one CHECK, one partial index)
Forward-only: yes

What:
  - ``gate_verdicts.asked_refs``: a JSON list of ``{"ref", "scan_id"}``, one entry
    for each ref the commit was asked for under this status name (``ref`` is null
    for a request without one) and the scan it was judged on for that ref. NULL on
    a verdict of before this revision, which was judged for its ``ref`` alone.
  - ``ix_gate_verdicts_asked_refs``: finds the head verdicts that name a scan
    there, for the retention sweeps.

    The entry without a ref has ``"more": true`` once the commit was asked for as more
    refs than are kept.

Notes:
  - Adding a nullable column without a default does not rewrite the table. The
    CHECK reads the table once, and the index has no row to hold at first.
    ``lock_timeout`` is 10 seconds.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0163"
down_revision: str | None = "0162"
branch_labels: str | None = None
depends_on: str | None = None

# Frozen with this revision (``models.gate_verdict`` holds the same number).
_MAX_ASKED = 65


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "gate_verdicts",
        sa.Column("asked_refs", postgresql.JSONB(none_as_null=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_gate_verdicts_asked_refs",
        "gate_verdicts",
        "asked_refs IS NULL OR CASE WHEN jsonb_typeof(asked_refs) = 'array' "
        f"THEN jsonb_array_length(asked_refs) BETWEEN 1 AND {_MAX_ASKED} ELSE false END",
    )
    op.create_index(
        "ix_gate_verdicts_asked_refs",
        "gate_verdicts",
        ["asked_refs"],
        postgresql_using="gin",
        postgresql_ops={"asked_refs": "jsonb_path_ops"},
        postgresql_where=sa.text("is_head AND asked_refs IS NOT NULL"),
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
