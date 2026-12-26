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
  run's start. A beat that kept its schedule file sends no later than that, and
  one that lost it counts from its start, so neither is called late early.

A crontab time that passed before the current beat started is different. A beat
that kept its schedule file (a container restart) sends it at once, and the
publish shows: that is ``late`` if it did not run. A beat that lost the file (a
new container) never sends it: with an earlier run on record, that is
``missed``, said as soon as beat has been up long enough to have sent it.

The grace is a quarter of the period, at least 10 minutes and at most 6 hours.
The floor covers a five-minute entry that waits behind a long task on a busy
worker. The ceiling keeps a weekly entry from staying silent for a day and a
half, while still covering a backup or a scan that holds a worker for hours.

Nothing is called late or missed unless the facts allow it. An entry with no
run on record is only late for a time the current beat was up for, and only if
retention cannot have removed the row. Without beat's start time (Redis
unreadable or flushed) an overdue entry with a run on record is ``unknown``.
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
)

#: Why a late run did not happen, when it can be told apart.
LATE_CAUSES: Final = (
    "beat_not_publishing",
    "not_published",
    "no_reply",
    "no_worker",
    "queue_backlog",
    "no_record",
    "queue_unknown",
)

#: What the scheduler as a whole is doing.
BEAT_STATES: Final = ("ok", "started", "stale", "unknown")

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
    #: The run before this one ended ``failed`` or ``interrupted``, or is open
    #: past its time limit. A task that hits its limit or is killed every time
    #: is otherwise only ever seen ``running``.
    previous_failed: bool = False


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
    #: When beat last published this entry.
    published_at: datetime | None = None
    #: False for an entry this server's schedule does not have.
    listed: bool = True


@dataclass(frozen=True)
class Verdict:
    state: str
    needs_attention: bool
    #: When the run was due, for a late or missed one.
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
    """``("late" | "missed" | "unknown" | "on_time", due)``."""
    due = _overdue_since(facts, now)
    if not facts.beat_readable:
        # Judged on the rows alone, with no beat start to lean on.
        if due is not None:
            return "unknown", due
        return "unknown" if facts.last_run is None else "on_time", None
    if due is None:
        return "on_time", None
    started = facts.beat_started_at
    if started is None:
        # A new installation: the beat line says there is no scheduler yet.
        return ("on_time", None) if facts.last_run is None else ("unknown", due)
    if facts.is_crontab and started > due:
        # Due before this beat was up.
        if facts.last_run is None:
            return "on_time", None
        sent = facts.published_at
        if sent is not None and sent >= due - _CLOCK_SLACK:
            in_grace = now <= sent + grace_for(facts.period)
            return ("on_time", None) if in_grace else ("late", due)
        # A beat that kept its schedule file sends within seconds of its start.
        return ("on_time", None) if now <= started + _GRACE_FLOOR else ("missed", due)
    # A missing row proves nothing once retention may have deleted it.
    if facts.last_run is None and due <= now - facts.retention:
        return "on_time", None
    return "late", due


def judge(facts: Facts, now: datetime) -> Verdict:
    last = facts.last_run
    if last is not None and last.outcome is None:
        if now - last.started_at > facts.time_limit + _CLOCK_SLACK:
            return Verdict("stalled", True)
        return Verdict("running", last.previous_failed)

    if facts.listed:
        lateness, due = _lateness(facts, now)
        if lateness in ("late", "missed"):
            return Verdict(lateness, True, due)
        if lateness == "unknown":
            return Verdict("unknown", True, due)
    quiet = "never_ran" if facts.listed else "unlisted"
    if last is None:
        return Verdict(quiet, False)
    if last.outcome == "succeeded":
        return Verdict("ok" if facts.listed else "unlisted", False)
    if last.outcome == "skipped":
        if last.skipped_reason in SKIPPED_OFF:
            return Verdict("off" if facts.listed else "unlisted", False)
        return Verdict("skipped", skipped_needs_attention(last.skipped_reason))
    if last.outcome == "retrying" and now - last.started_at > facts.time_limit + _RETRY_WAIT:
        # No attempt followed, so it is not in progress: the last one failed.
        return Verdict("failed", True)
    if last.outcome in ("failed", "retrying", "interrupted"):
        return Verdict(last.outcome, True)
    return Verdict("unknown", True)


def beat_state_of(
    published_at: datetime | None,
    started_at: datetime | None,
    *,
    first_interval: timedelta,
    stale_after: timedelta,
    now: datetime,
) -> str:
    """``ok``, ``started``, ``stale`` or ``unknown`` (nothing on record).

    A beat that started less than ``first_interval`` (the shortest period) ago
    and has not published since is ``started``: nothing is due from it yet,
    however old the publish left by the beat before it.
    """
    published_since_start = published_at is not None and (
        started_at is None or published_at >= started_at
    )
    if (
        started_at is not None
        and not published_since_start
        and now - started_at <= first_interval + _CLOCK_SLACK
    ):
        return "started"
    if published_at is None:
        # Up for longer than its shortest interval with nothing sent.
        return "unknown" if started_at is None else "stale"
    return "stale" if now - published_at > stale_after else "ok"


def sent_since(*, is_crontab: bool, due: datetime, last_started: datetime | None) -> datetime:
    """The earliest publish that can be the one for the run that is missing.

    An interval entry is counted by beat from its own last publish, which is
    earlier than ``due`` by as long as the last run waited in the queue, so
    anything published after that run started is a newer message.
    """
    if not is_crontab and last_started is not None:
        return last_started + _CLOCK_SLACK
    return due - _CLOCK_SLACK


@dataclass(frozen=True)
class CauseFacts:
    #: One of ``BEAT_STATES``.
    beat_state: str
    entry_published_at: datetime | None
    #: See ``sent_since``.
    sent_since: datetime
    #: ``None`` when it could not be read.
    queue_length: int | None
    #: Whether a worker consumes the queue; ``None`` when that cannot be told.
    has_consumer: bool | None
    #: False when no worker at all answered the question.
    workers_replied: bool | None = None


def late_cause(facts: CauseFacts) -> str:
    """The most that can be said for certain about why a run is missing."""
    if facts.beat_state in ("stale", "unknown"):
        return "beat_not_publishing"
    if facts.entry_published_at is None or facts.entry_published_at < facts.sent_since:
        return "not_published"
    if facts.workers_replied is False:
        return "no_reply"
    if facts.has_consumer is False:
        return "no_worker"
    if facts.queue_length is None:
        return "queue_unknown"
    if facts.queue_length > 0:
        return "queue_backlog"
    return "no_record"


__all__ = [
    "BEAT_STATES",
    "LATE_CAUSES",
    "SKIPPED_ATTENTION",
    "SKIPPED_NORMAL",
    "SKIPPED_OFF",
    "TASK_STATES",
    "CauseFacts",
    "Facts",
    "LastRun",
    "Verdict",
    "beat_state_of",
    "grace_for",
    "judge",
    "late_cause",
    "sent_since",
    "skipped_needs_attention",
]
