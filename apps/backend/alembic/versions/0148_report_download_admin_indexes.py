# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""report_downloads: indexes for the organization-wide download history

Revision ID: 0148
Revises: 0147
Create Date: 2026-12-26

Kind: schema (two additive indexes; no column change, no data migration)
Forward-only: yes

What:
  - ``ix_report_downloads_created_at_id`` on ``(created_at, id)``: the list of
    every download, newest first, paged by those two columns. The retention
    sweep's ``created_at < cutoff`` can use it too.
  - ``ix_report_downloads_user_created_at`` on ``(user_id, created_at, id)``:
    the same list for one user. The existing indexes lead with the project or
    the team, so a user with few or old downloads was found only by reading
    the whole table.

Notes:
  - A plain build inside the migration's transaction, as in 0111:
    ``CONCURRENTLY`` needs Alembic's autocommit block, which releases the
    run's migration advisory lock. The build blocks writes to
    ``report_downloads`` while it runs: a download made during the build waits
    for it. An operator with a very large table can create both indexes
    ``CONCURRENTLY`` with the same names and columns before upgrading (as in
    0110), and this revision then skips them. A ``CONCURRENTLY`` build that
    failed leaves an invalid index of that name, which ``IF NOT EXISTS`` would
    keep, so it is dropped first.
  - ``lock_timeout`` is 10 seconds, as in 0144: rather than queueing behind a
    long transaction, the upgrade fails and can be run again.
  - No GRANT: an index needs none.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0148"
down_revision: str | None = "0147"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEXES = (
    (
        "ix_report_downloads_created_at_id",
        "CREATE INDEX IF NOT EXISTS ix_report_downloads_created_at_id "
        "ON report_downloads (created_at, id)",
        "DROP INDEX ix_report_downloads_created_at_id",
    ),
    (
        "ix_report_downloads_user_created_at",
        "CREATE INDEX IF NOT EXISTS ix_report_downloads_user_created_at "
        "ON report_downloads (user_id, created_at, id)",
        "DROP INDEX ix_report_downloads_user_created_at",
    ),
)

_INVALID = sa.text(
    "SELECT 1 FROM pg_index WHERE indexrelid = to_regclass(:name) AND NOT indisvalid"
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    for name, create, drop in _INDEXES:
        if op.get_bind().execute(_INVALID, {"name": name}).first() is not None:
            op.execute(drop)
        op.execute(create)
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
