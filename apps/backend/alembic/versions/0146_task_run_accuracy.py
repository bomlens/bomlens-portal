# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""task_runs: two more outcomes and the schedule entry that sent the run

Revision ID: 0146
Revises: 0145
Create Date: 2026-12-26

Kind: schema (one nullable column, one wider check, one partial index)
Forward-only: yes

What:
  - ``ck_task_runs_outcome`` also accepts ``retrying`` and ``interrupted``.
  - ``task_runs.schedule_name``: the beat entry that sent the run.
  - ``ix_task_runs_schedule_started`` on ``(schedule_name, started_at DESC)``
    for the rows that have one: the newest run of each schedule entry.

Why:
  - A retried attempt was stored as ``failed``, like the last one, and a run
    whose worker was killed was closed with the result of the run after it.
  - One task can have several beat entries and can also be run by hand, so the
    task name does not say which schedule a run belongs to.

Notes:
  - No row is written. Older rows keep the outcome they have and a NULL
    ``schedule_name``.
  - A worker of the previous release keeps working: it writes neither the new
    values nor the new column. If a message is delivered again while workers
    of both releases run, the older one can close the newer one's row with its
    own result, as it did before.
  - The grants of 0075 are on the table, so they cover the new column.
  - Takes an ``ACCESS EXCLUSIVE`` lock on ``task_runs`` while the check reads
    the table once and the index is built (one row per task execution, 90 days
    kept), so ``lock_timeout`` is set to 10 seconds first, as in 0145. A
    worker that wants to write a row in that time waits.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0146"
down_revision: str | None = "0145"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.drop_constraint("ck_task_runs_outcome", "task_runs", type_="check")
    op.create_check_constraint(
        "ck_task_runs_outcome",
        "task_runs",
        "outcome IS NULL OR outcome IN "
        "('succeeded', 'failed', 'skipped', 'retrying', 'interrupted')",
    )
    op.add_column("task_runs", sa.Column("schedule_name", sa.String(length=128), nullable=True))
    op.create_index(
        "ix_task_runs_schedule_started",
        "task_runs",
        ["schedule_name", sa.text("started_at DESC")],
        postgresql_where=sa.text("schedule_name IS NOT NULL"),
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
