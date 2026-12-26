# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""vulnerability_finding_verdict_archive: the runtime role may read it

Revision ID: 0145
Revises: 0144
Create Date: 2026-12-26

Phase: backups on installations with separate database roles
Kind: privileges only (no schema or data change)
Forward-only: yes

What:
  - GRANT SELECT on ``vulnerability_finding_verdict_archive`` to
    ``trustedoss_app``. INSERT, UPDATE and DELETE stay revoked (0117).

Why:
  - The daily backup and the one on the admin screen run ``pg_dump`` as the
    runtime role, and pg_dump stops at the first table it may not read. 0117
    left the role with no privilege on this one.
  - The table holds what the scan findings' columns held before 0117, which
    the same role could read there.

Notes:
  - A no-op where the role does not exist (one database role).
"""

from __future__ import annotations

from alembic import op

revision = "0145"
down_revision = "0144"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT ON vulnerability_finding_verdict_archive TO trustedoss_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
