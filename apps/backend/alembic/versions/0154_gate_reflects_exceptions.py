# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""organizations: whether the build gate leaves out what an exception released

Revision ID: 0154
Revises: 0152
Create Date: 2026-12-29

Phase: DevSecOps stage 4 (D4-10)
Kind: schema (one column; no data migration)
Forward-only: yes

What:
  - ``organizations.gate_reflects_exceptions`` BOOLEAN NOT NULL. Rows that
    exist get ``false``; the column's DEFAULT is then ``true``.

Why:
  - With the value on, ``gate`` does not count a critical finding that an
    approved exception released, so a build can pass that failed before. A new
    organization starts that way. One that exists keeps its result until a
    super admin turns it on.

Notes:
  - ``ADD COLUMN`` with a constant default rewrites no rows, and ``SET
    DEFAULT`` applies to rows inserted afterwards.
  - ``GATE_FIELD_REFLECTS_EXCEPTIONS``, when set, decides for every
    organization instead (``services.stated_gate``).
  - The model's Python-side default is the same
    (``models.auth.Organization``); a contract test holds the two together.
  - Takes a short ``ACCESS EXCLUSIVE`` lock on ``organizations``, so
    ``lock_timeout`` is set to 10 seconds first, as in 0146.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0154"
down_revision: str | None = "0152"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "organizations",
        sa.Column(
            "gate_reflects_exceptions",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.alter_column(
        "organizations",
        "gate_reflects_exceptions",
        existing_type=sa.Boolean(),
        existing_nullable=False,
        server_default=sa.text("true"),
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
