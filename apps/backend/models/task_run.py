# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One row per background task execution.

Seventeen periodic tasks run in this deployment. Five of them record anything
at all, and those five write to singleton sync-state rows that hold only the
most recent tick. So the questions an operator actually asks after an
incident have had no answer: how many times has this failed, how long has it
been failing, what did it delete last night, why did it skip.

The columns come from those questions rather than from what Celery happens to
expose. Attempt count and outcome answer "how often"; the two timestamps
answer "since when" and "how long"; ``result`` answers "how much"; and
``skipped_reason`` answers "why nothing happened".

Names are inherited, not invented. ``celery_task_id`` matches the column
``models.scan.Scan`` already carries for the same value, ``skipped_reason``
matches the sync-state tables, and ``result`` follows the
``detail_code`` / ``detail_params`` pairing that ``admin_health_service``
uses in six places.

Boundaries, so this table does not become a second version of something that
already exists:

Scans are not recorded here. ``scans`` already carries status, timings and
``celery_task_id``, and a scan is user-facing domain data while this table is
operator-facing background bookkeeping. Two homes for one fact means neither
is authoritative.

The sync-state tables stay. They answer "what is the state right now" from a
single row, which is cheaper than scanning history for a max. This table
answers "what happened over time". Both are written in the same transaction so
they cannot disagree.

Scheduled-but-not-yet-run work is not recorded here either. ``task_prerun``
fires when a task starts, so a row exists only for work that actually began.
Pre-writing rows for beat's schedule would make "beat never fired" and "the
task started and died" look identical, and those need different responses.
The admin API composes the schedule with these rows instead.

Unlike ``audit_logs``, this is not evidence about people. It is diagnostic
data with a retention window, and the operational retention sweep deletes
rows past ``TASK_RUN_RETENTION_DAYS``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base

# Defined locally rather than imported from a sibling model: the two that
# export these (auth, scan) both import from this package, and taking them
# from either one puts this module inside that cycle. scan.py declares its own
# copies for the same reason.
UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: How a run ended. A row with ``NULL`` here is still running, which is a
#: state rather than a value: the task is in flight right now, or its worker
#: was killed and nothing has reported it yet. A stale one is itself a finding.
#:
#: ``retrying``     this attempt failed and Celery will run another one.
#: ``failed``       it failed and nothing will run it again.
#: ``skipped``      it did no work; ``skipped_reason`` says why. That includes
#:                  tasks that catch their own failure and return a reason
#:                  (``trivy_failed``, ``feed_unavailable``, ``unexpected:...``).
#: ``interrupted``  the portal learned that this run will not report an end:
#:                  its message was delivered again, or it was cancelled.
#:                  ``finished_at`` is then when the portal learned it, not
#:                  when the run stopped, which nobody recorded. A run that
#:                  turns out to be alive replaces this with its own result.
#:
#: Rows written before 0.32.0 hold ``failed`` for attempts that were retried,
#: and no ``error``.
TASK_RUN_OUTCOME_VALUES = ("succeeded", "failed", "skipped", "retrying", "interrupted")

#: ``result.detail_code`` of an ``interrupted`` row: how the portal learned it.
TASK_RUN_REDELIVERED = "task_run.redelivered"
TASK_RUN_CANCELLED = "task_run.cancelled"
TASK_RUN_EXPIRED = "task_run.expired"


class TaskRun(Base):
    """A single execution of a background task."""

    __tablename__ = "task_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, server_default=GEN_UUID
    )

    #: Registered Celery name, e.g. ``trustedoss.kev_catalog_refresh``.
    task_name: Mapped[str] = mapped_column(String(128), nullable=False)

    #: Celery's id for this execution. Retries keep the same id, which is what
    #: groups the attempts of one dispatch together.
    celery_task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    #: The request that dispatched this, when there was one. Beat has none.
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    #: The beat entry that sent this run, e.g. ``daily-auto-backup``. The task
    #: name does not say it: one task can have several entries and can also be
    #: run by hand. NULL for a run a person or another task started, and for
    #: every row written before 0.32.0.
    schedule_name: Mapped[str | None] = mapped_column(String(128), nullable=True)

    #: 1 for a first run, 2 for the first retry, and so on. A count column
    #: instead of a row per attempt would lose why the third try failed when
    #: the first two failed differently.
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    outcome: Mapped[str | None] = mapped_column(String(16), nullable=True)

    #: Why a run that succeeded technically did no work. Vocabulary lives in
    #: ``models.sync_state``; see ``SKIPPED_REASON_VALUES`` there.
    skipped_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)

    #: ``{"detail_code": ..., "detail_params": {...}}``. A code plus arguments
    #: rather than a sentence, so counts can be aggregated and the UI can
    #: render EN and KO without storing prose in the database.
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    #: What a ``failed`` or ``retrying`` run raised, as
    #: ``services.task_run_errors.describe_error`` writes it: exception types,
    #: fixed phrases and where in the portal's code it was raised. Never the
    #: full traceback, and the message only for the types listed there.
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint(
            "outcome IS NULL OR outcome IN "
            "('succeeded', 'failed', 'skipped', 'retrying', 'interrupted')",
            name="ck_task_runs_outcome",
        ),
        CheckConstraint("attempt >= 1", name="ck_task_runs_attempt_positive"),
        # The admin list is "this task, most recent first".
        Index("ix_task_runs_name_started", "task_name", text("started_at DESC")),
        # The newest run of each schedule entry.
        Index(
            "ix_task_runs_schedule_started",
            "schedule_name",
            text("started_at DESC"),
            postgresql_where=text("schedule_name IS NOT NULL"),
        ),
        # The retention sweep deletes by age across all tasks.
        Index("ix_task_runs_started_at", "started_at"),
        # Grouping the attempts of one dispatch for the drawer.
        Index("ix_task_runs_celery_task_id", "celery_task_id"),
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<TaskRun {self.task_name} attempt={self.attempt} "
            f"outcome={self.outcome}>"
        )
