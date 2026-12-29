# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scans: the branch a scan without a ref was given by the remote

Revision ID: 0150
Revises: 0149
Create Date: 2026-12-29

Kind: schema (one nullable column)
Forward-only: yes

What:
  - ``scans.fetched_branch``: the branch git checked out for a scan whose
    request named no ref (the remote's default branch at that moment).

Why:
  - The Scan button and scheduled scans name no ref, so nothing said that they
    had read the project's default branch, and an older scan that named it
    stayed the project's current one.

Notes:
  - No row is written. The name was not kept for earlier scans, so they stay
    NULL and count as they did.
  - ``scans.ref`` is what the request named and the key of retention. This
    column is neither, and no value is copied between the two.
  - A worker of the previous release keeps working: it leaves the column NULL.
  - A nullable column without a default does not rewrite the table. The
    ``ACCESS EXCLUSIVE`` lock is short but waits for running statements, so
    ``lock_timeout`` is set to 10 seconds first, as in 0147.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0150"
down_revision: str | None = "0149"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column("scans", sa.Column("fetched_branch", sa.String(length=255), nullable=True))
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
