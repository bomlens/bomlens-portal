# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What state a scheduled task is in, as pure functions of the facts.

No I/O and no clock: ``now`` is an argument. ``services.admin_task_service``
gathers the facts; ``tests/unit/services/test_task_health.py`` walks the
combinations. The vocabularies below are mirrored by the client and pinned in
``tests/contracts/task-schedules.json``.

Lateness
--------

A run is late when the time it was due, plus a grace period, has passed with no
run started since:

* crontab: due is the latest time the crontab names.
* interval: due is one period after the later of beat's start and the last
  run's start, because beat counts an interval from its own start again after
  a restart.

The grace is a quarter of the period, at least 10 minutes and at most 6 hours.
The floor covers a five-minute entry that waits behind a long task on a busy
worker. The ceiling keeps a weekly entry from staying silent for a day and a
half, while still covering a backup or a scan that holds a worker for hours.

Nothing is called late unless the facts allow it. A crontab time before beat
started was never sent; a row older than the retention window has been
deleted; and without beat's start time (Redis unreadable or flushed) the
answer is ``unknown``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from models.sync_state import (
    SYNC_SKIPPED_BELOW_RELATIVE_FLOOR,
    SYNC_SKIPPED_DISABLED,
    SYNC_SKIPPED_FEED_BELOW_SANITY_FLOOR,
    SYNC_SKIPPED_FEED_UNAVAILABLE,
    SYNC_SKIPPED_NO_DATASET,
    SYNC_SKIPPED_NO_PRODUCTS_MAPPED,
    SYNC_SKIPPED_REFRESH_DISABLED,
    SYNC_SKIPPED_SNAPSHOT_TOO_LARGE,
    TASK_SKIPPED_IGNORED,
    TASK_SKIPPED_INVALID_SCAN_ID,
    TASK_SKIPPED_LOCKED_OR_NOT_SUCCEEDED,
    TASK_SKIPPED_METRICS_DISABLED,
    TASK_SKIPPED_NOT_ARMED,
    TASK_SKIPPED_NOT_CONFIGURED,
    TASK_SKIPPED_REFUSED_EMPTY_REPLACEMENT,
    TASK_SKIPPED_SBOM_FILE_MISSING,
    TASK_SKIPPED_TRIVY_FAILED,
    TASK_SKIPPED_TRIVY_NOT_INSTALLED,
    TASK_SKIPPED_TRIVY_TIMEOUT,
)

#: Worst first: the list is sorted by this order.
TASK_STATES: Final = (
    "late",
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
)

#: Why a late run did not happen, when it can be told apart.
LATE_CAUSES: Final = (
    "beat_not_publishing",
    "not_published",
    "no_worker",
    "queue_backlog",
    "no_record",
    "queue_unknown",
)

#: The feature is switched off or has nowhere to send its work.
SKIPPED_OFF: Final = frozenset(
    {
        SYNC_SKIPPED_DISABLED,
        TASK_SKIPPED_NOT_CONFIGURED,
        TASK_SKIPPED_METRICS_DISABLED,
        TASK_SKIPPED_NOT_ARMED,
    }
)
#: Nothing to do, or a part switched off on purpose. ``empty_catalog`` is what
#: the EPSS refresh writes on an installation with no vulnerabilities yet.
SKIPPED_NORMAL: Final = frozenset(
    {
        SYNC_SKIPPED_REFRESH_DISABLED,
        SYNC_SKIPPED_NO_PRODUCTS_MAPPED,
        TASK_SKIPPED_LOCKED_OR_NOT_SUCCEEDED,
        TASK_SKIPPED_IGNORED,
        "empty_catalog",
    }
)
#: Work that should have happened and did not. Anything not listed anywhere,
#: including ``unexpected:<ExceptionName>``, is treated the same.
SKIPPED_ATTENTION: Final = frozenset(
    {
        SYNC_SKIPPED_FEED_UNAVAILABLE,
        SYNC_SKIPPED_FEED_BELOW_SANITY_FLOOR,
        SYNC_SKIPPED_BELOW_RELATIVE_FLOOR,
        SYNC_SKIPPED_NO_DATASET,
        SYNC_SKIPPED_SNAPSHOT_TOO_LARGE,
        TASK_SKIPPED_INVALID_SCAN_ID,
        TASK_SKIPPED_REFUSED_EMPTY_REPLACEMENT,
        TASK_SKIPPED_SBOM_FILE_MISSING,
        TASK_SKIPPED_TRIVY_FAILED,
        TASK_SKIPPED_TRIVY_NOT_INSTALLED,
        TASK_SKIPPED_TRIVY_TIMEOUT,
    }
)

#: A run may have started a little before the second beat meant.
_CLOCK_SLACK: Final = timedelta(seconds=60)
_GRACE_FLOOR: Final = timedelta(minutes=10)
_GRACE_CEILING: Final = timedelta(hours=6)
#: How long past the time limit a retry may still be on its way. The longest
#: backoff between attempts is ten minutes; a ``retrying`` row can stay the
#: last one for ever, when its message was cancelled or expired while waiting.
_RETRY_WAIT: Final = timedelta(hours=1)


@dataclass(frozen=True)
class LastRun:
    started_at: datetime
    outcome: str | None
    skipped_reason: str | None = None
    #: The run before this one ended ``interrupted``. A task killed on every
    #: delivery leaves only such rows behind an open one and never ``failed``.
    after_interrupted: bool = False


@dataclass(frozen=True)
class Facts:
    period: timedelta
    #: The latest time a crontab names; ``None`` for an interval entry.
    previous_due: datetime | None
    is_crontab: bool
    last_run: LastRun | None
    time_limit: timedelta
    #: False when Redis could not be read: the three fields below mean nothing.
    beat_readable: bool
    beat_started_at: datetime | None
    #: ``TASK_RUN_RETENTION_DAYS`` as a duration.
    retention: timedelta


@dataclass(frozen=True)
class Verdict:
    state: str
    needs_attention: bool
    #: When the missed run was due, for a late one.
    due_at: datetime | None = None


def grace_for(period: timedelta) -> timedelta:
    return min(max(period / 4, _GRACE_FLOOR), _GRACE_CEILING)


def skipped_needs_attention(reason: str | None) -> bool:
    return reason not in SKIPPED_OFF and reason not in SKIPPED_NORMAL


def _overdue_since(facts: Facts, now: datetime) -> datetime | None:
    """The due time of a run that the rows say is missing, else ``None``."""
    grace = grace_for(facts.period)
    last = facts.last_run.started_at if facts.last_run else None
    if facts.is_crontab:
        due = facts.previous_due
        if due is None or now <= due + grace:
            return None
        if last is not None and last >= due - _CLOCK_SLACK:
            return None
        return due
    anchors = [t for t in (last, facts.beat_started_at) if t is not None]
    if not anchors:
        return None
    due = max(anchors) + facts.period
    return due if now > due + grace else None


def _lateness(facts: Facts, now: datetime) -> tuple[str, datetime | None]:
    """``("late" | "unknown" | "on_time", due)``."""
    if not facts.beat_readable:
        # Judged on the rows alone, with no beat start to lean on.
        due = _overdue_since(facts, now)
        if due is not None:
            return "unknown", due
        return "unknown" if facts.last_run is None else "on_time", None
    due = _overdue_since(facts, now)
    if due is None:
        return "on_time", None
    if facts.beat_started_at is None:
        return "unknown", due
    if facts.is_crontab and facts.beat_started_at > due:
        return "on_time", None
    # A missing row proves nothing once retention may have deleted it.
    if facts.last_run is None and due <= now - facts.retention:
        return "unknown", due
    return "late", due


def judge(facts: Facts, now: datetime) -> Verdict:
    last = facts.last_run
    if last is not None and last.outcome is None:
        if now - last.started_at > facts.time_limit + _CLOCK_SLACK:
            return Verdict("stalled", True)
        return Verdict("running", last.after_interrupted)

    lateness, due = _lateness(facts, now)
    if lateness == "late":
        return Verdict("late", True, due)
    if lateness == "unknown":
        return Verdict("unknown", True, due)
    if last is None:
        return Verdict("never_ran", False)
    if last.outcome == "succeeded":
        return Verdict("ok", False)
    if last.outcome == "skipped":
        if last.skipped_reason in SKIPPED_OFF:
            return Verdict("off", False)
        return Verdict("skipped", skipped_needs_attention(last.skipped_reason))
    if last.outcome == "retrying" and now - last.started_at > facts.time_limit + _RETRY_WAIT:
        # No attempt followed, so it is not in progress: the last one failed.
        return Verdict("failed", True)
    if last.outcome in ("failed", "retrying", "interrupted"):
        return Verdict(last.outcome, True)
    return Verdict("unknown", True)


@dataclass(frozen=True)
class CauseFacts:
    #: When beat last published anything, and this entry.
    published_at: datetime | None
    entry_published_at: datetime | None
    #: Longer than this without any publish means beat is not publishing.
    stale_after: timedelta
    #: ``None`` when it could not be read.
    queue_length: int | None
    #: Whether a worker consumes the queue; ``None`` when it cannot be asked.
    has_consumer: bool | None


def late_cause(facts: CauseFacts, due: datetime, now: datetime) -> str:
    """The most that can be said for certain about why a run is missing."""
    if facts.published_at is None or now - facts.published_at > facts.stale_after:
        return "beat_not_publishing"
    if facts.entry_published_at is None or facts.entry_published_at < due - _CLOCK_SLACK:
        return "not_published"
    if facts.has_consumer is False:
        return "no_worker"
    if facts.queue_length is None:
        return "queue_unknown"
    if facts.queue_length > 0:
        return "queue_backlog"
    return "no_record"


__all__ = [
    "LATE_CAUSES",
    "SKIPPED_ATTENTION",
    "SKIPPED_NORMAL",
    "SKIPPED_OFF",
    "TASK_STATES",
    "CauseFacts",
    "Facts",
    "LastRun",
    "Verdict",
    "grace_for",
    "judge",
    "late_cause",
    "skipped_needs_attention",
]
