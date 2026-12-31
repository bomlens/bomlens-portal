# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Validate the CHECKs of 0161

Revision ID: 0162
Revises: 0161
Create Date: 2026-12-31

Kind: schema (validates three CHECKs)
Forward-only: yes
Idempotent: yes

Notes:
  - Outside of the transaction that added them: that one holds an ACCESS EXCLUSIVE
    lock on the tables until it is committed, and to validate reads them whole.
    VALIDATE CONSTRAINT alone lets others read and write.
  - ``env.py`` runs every revision in one transaction and holds an advisory lock
    until it is committed. ``autocommit_block`` commits it, so the session holds the
    lock through the block, and the next transaction has it again.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "0162"
down_revision: str | None = "0161"
branch_labels: str | None = None
depends_on: str | None = None

#: ``MIGRATION_ADVISORY_LOCK_KEY`` of ``env.py``.
_LOCK_KEY = 6075166039590127442


def upgrade() -> None:
    op.execute(sa.text("SELECT pg_advisory_lock(:key)").bindparams(key=_LOCK_KEY))
    with op.get_context().autocommit_block():
        op.execute("SET lock_timeout = '10s'")
        op.execute(
            "ALTER TABLE source_match_items VALIDATE CONSTRAINT ck_source_match_items_first_state"
        )
        op.execute(
            "ALTER TABLE security_findings "
            "VALIDATE CONSTRAINT ck_security_findings_resolution_context"
        )
        op.execute(
            "ALTER TABLE security_finding_episodes "
            "VALIDATE CONSTRAINT ck_security_finding_episodes_resolution_context"
        )
        op.execute("RESET lock_timeout")
    op.execute(sa.text("SELECT pg_advisory_xact_lock(:key)").bindparams(key=_LOCK_KEY))
    op.execute(sa.text("SELECT pg_advisory_unlock(:key)").bindparams(key=_LOCK_KEY))


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
