"""organizations: new organizations hold loosening policy changes for approval

Revision ID: 0145
Revises: 0144
Create Date: 2026-12-25

Phase: DevSecOps stage 4 (D4-6)
Kind: schema (one column default; no data migration)
Forward-only: yes

What:
  - ``organizations.policy_change_approval`` DEFAULT changes from ``'off'``
    (0124) to ``'loosening_only'``.

Why:
  - A policy change that weakens enforcement waits for a second person unless
    an organization says otherwise. 0124 kept the default at ``off`` for the
    0.31.x patch series.

Notes:
  - No row is written. ``SET DEFAULT`` applies to rows inserted afterwards, so
    every organization that exists at the upgrade keeps the value it has,
    ``off`` for one that never set it.
  - The model's Python-side default changes with it
    (``models.auth.Organization``); a contract test holds the two together.
  - Takes a short ``ACCESS EXCLUSIVE`` lock on ``organizations``, so
    ``lock_timeout`` is set to 10 seconds first, as in 0122 and 0124.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0145"
down_revision: str | None = "0144"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.alter_column(
        "organizations",
        "policy_change_approval",
        existing_type=sa.String(16),
        existing_nullable=False,
        server_default=sa.text("'loosening_only'"),
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
