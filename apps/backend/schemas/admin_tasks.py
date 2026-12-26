# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Schemas of the scheduled-task history API (``/v1/admin/tasks``)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

TaskState = Literal[
    "late",
    "missed",
    "stalled",
    "failed",
    "interrupted",
    "skipped",
    "retrying",
    "unknown",
    "never_ran",
    "running",
    "ok",
    "off",
    "unlisted",
]
LateCause = Literal[
    "beat_not_publishing",
    "not_published",
    "no_reply",
    "no_worker",
    "queue_backlog",
    "no_record",
    "queue_unknown",
]
RunOutcome = Literal["running", "succeeded", "failed", "skipped", "retrying", "interrupted"]


class ScheduleSpecOut(BaseModel):
    """The schedule as data. Crontab fields are UTC."""

    kind: Literal["crontab", "interval"]
    every_seconds: int | None = None
    minute: str | None = None
    hour: str | None = None
    day_of_week: str | None = None
    day_of_month: str | None = None
    month_of_year: str | None = None


class TaskRunOut(BaseModel):
    id: uuid.UUID
    schedule_name: str | None
    task_name: str
    celery_task_id: str | None
    attempt: int
    started_at: datetime
    finished_at: datetime | None
    #: ``running`` is a row with no outcome yet.
    outcome: RunOutcome
    #: Seconds from start to end; absent for a running or an interrupted run,
    #: whose end time nobody recorded.
    duration_seconds: float | None
    #: A running row older than the task's time limit.
    past_time_limit: bool = False
    skipped_reason: str | None = None
    skipped_needs_attention: bool = False
    detail_code: str | None = None
    #: Only the counts and window times a sweep reports.
    detail_params: dict[str, int | str] | None = None
    #: Exception types and fixed phrases, as recorded. Never a traceback.
    error: str | None = None


class BeatStatusOut(BaseModel):
    #: ``started``: restarted within the shortest period, nothing due yet.
    #: ``unknown`` when Redis cannot be read or holds nothing.
    state: Literal["ok", "started", "stale", "unknown"]
    last_published_at: datetime | None
    started_at: datetime | None
    #: Longer than this without a publish is ``stale``.
    stale_after_seconds: int


class TaskScheduleOut(BaseModel):
    name: str
    #: Absent for an entry this process does not schedule itself.
    task_name: str | None
    queue: str | None
    schedule: ScheduleSpecOut | None
    next_run_at: datetime | None
    time_limit_seconds: int | None
    state: TaskState
    needs_attention: bool
    late_cause: LateCause | None = None
    #: When the run that is missing was due.
    due_at: datetime | None = None
    last_run: TaskRunOut | None = None
    last_success_at: datetime | None = None
    #: A run before the last one ended ``failed`` or ``interrupted``, or was
    #: left open past its time limit.
    previous_failed: bool = False


class TaskScheduleListOut(BaseModel):
    generated_at: datetime
    beat: BeatStatusOut
    retention_days: int
    items: list[TaskScheduleOut]


class TaskRunPageOut(BaseModel):
    items: list[TaskRunOut]
    has_more: bool = Field(description="Whether a next page exists. Rows are not counted.")
    next_cursor: str | None = None


__all__ = [
    "BeatStatusOut",
    "LateCause",
    "RunOutcome",
    "ScheduleSpecOut",
    "TaskRunOut",
    "TaskRunPageOut",
    "TaskScheduleListOut",
    "TaskScheduleOut",
    "TaskState",
]
