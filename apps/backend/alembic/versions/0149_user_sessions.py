# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""users.sessions_revoked_at and refresh_tokens.session_started_at

Revision ID: 0149
Revises: 0148
Create Date: 2026-12-27

Phase: administrator session view and sign-out
Kind: schema (two nullable columns, no data migration)
Forward-only: yes

What:
  - ``users.sessions_revoked_at``: when an administrator last ended every
    session of the account. Access tokens minted before it are refused.
  - ``refresh_tokens.session_started_at``: when the sign-in this token descends
    from happened. A rotation copies it from the token it replaces.

Notes:
  - Existing rows stay NULL. For a user that means no revocation. For a token it
    means the start is not known, and it stays unknown for as long as that
    session is renewed: the row only says when it was last renewed.
  - Both columns are nullable without a default, so the previous version keeps
    writing both tables while an upgrade replaces its processes.
  - Adding a nullable column rewrites nothing. ``lock_timeout`` is 10 seconds,
    as in 0126, because ``users`` is read by every request.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0149"
down_revision = "0148"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "users", sa.Column("sessions_revoked_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "refresh_tokens",
        sa.Column("session_started_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
