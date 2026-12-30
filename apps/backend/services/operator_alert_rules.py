# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""When super admins are told that something has stopped, as pure functions.

No I/O and no clock: ``now`` is an argument. ``services.operator_alert_readings``
says how each watched thing is, ``tasks.operator_alert`` keeps the states and
sends what is decided here.

A reading is bad, good or unknown. Unknown is neither: it does not start a
problem, does not end one, and never causes a notice by itself.

* Bad for :data:`PROBLEM_HOLD` is told once. A volume that then turns critical
  and stays so for as long is told once more.
* While it stays bad it is told again after :func:`repeat_after`, so a notice
  that was lost on its way is not the last word.
* Good for :data:`RECOVERY_HOLD` ends the problem. Until then a relapse is the
  same problem. The recovery is told once nothing in its group is left that
  somebody was told about.
* Everything new in one group in one run is one notice.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Final, Literal

from services.task_health import grace_for

PROBLEM_HOLD: Final = timedelta(minutes=15)
RECOVERY_HOLD: Final = timedelta(minutes=30)
#: With no run for longer than this, "since" no longer means "without a break".
CHECK_GAP: Final = timedelta(minutes=15)
REPEAT_DAILY: Final = timedelta(hours=24)
REPEAT_WEEKLY: Final = timedelta(days=7)
#: A notice nobody could be sent for this long says something that may be over.
NOTICE_MAX_AGE: Final = timedelta(hours=1)
NOTICE_RETENTION: Final = timedelta(days=30)
#: A worker's clock against the database's.
CLOCK_SLACK: Final = timedelta(seconds=60)

Group = Literal["disk", "backup", "audit_export", "tasks", "source_match"]
Severity = Literal["warning", "critical"]

BACKUP: Final = "backup"
AUDIT_EXPORT: Final = "audit_export"
#: The match service is paused after failures. Nothing reads or tells it yet.
SOURCE_MATCH: Final = "source_match"
_DISK: Final = "disk:"
_TASK: Final = "task:"


def disk_subject(volume: str) -> str:
    return _DISK + volume


def task_subject(schedule_name: str) -> str:
    return _TASK + schedule_name


def group_of(subject: str) -> Group:
    if subject.startswith(_DISK):
        return "disk"
    if subject.startswith(_TASK):
        return "tasks"
    if subject == SOURCE_MATCH:
        return "source_match"
    return "backup" if subject == BACKUP else "audit_export"


def name_of(subject: str) -> str:
    """The volume or beat entry a subject stands for."""
    return subject.split(":", 1)[-1]


# ---------------------------------------------------------------------------
# Is a beat entry late?
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScheduleFacts:
    period: timedelta
    #: The latest time a crontab names whose ``allowance`` has passed;
    #: ``None`` for an interval entry.
    crontab_due: datetime | None
    is_crontab: bool
    #: See :func:`allowance_for`.
    allowance: timedelta
    last_started_at: datetime | None
    #: ``None`` when beat's start is not known.
    beat_started_at: datetime | None
    #: False when the last restore could not be read.
    restore_known: bool
    restored_at: datetime | None
    #: How long ``task_runs`` keeps its rows.
    retention: timedelta


def allowance_for(period: timedelta, longest_on_queue: timedelta) -> timedelta:
    """How late a run may start before it counts: the grace of the
    scheduled-tasks screen, and one task as long as its queue allows ahead."""
    return grace_for(period) + longest_on_queue


def judge_schedule(facts: ScheduleFacts, now: datetime) -> Literal["bad", "good", "unknown"]:
    """Whether the run that was due has started, whatever became of it.

    Not ``task_health.judge``: that calls an entry fine again as soon as the
    next due time comes, for as long as its grace lasts. For a daily task that
    never runs that would be a recovery every day.

    Bad only when the missing run was due while the current beat was up, after
    the last restore, and recently enough for its row to still be there. A due
    time that passed while the installation was down is unknown.
    """
    last = facts.last_started_at
    anchors = [t for t in (last, facts.beat_started_at, facts.restored_at) if t is not None]
    if facts.is_crontab:
        due = facts.crontab_due
        if due is None:
            return "unknown"
        if last is not None and last >= due - CLOCK_SLACK:
            return "good"
    else:
        if last is not None and now <= last + facts.period + facts.allowance:
            return "good"
        if not anchors:
            return "unknown"
        due = max(anchors) + facts.period
        if now <= due + facts.allowance:
            return "unknown"
    if facts.beat_started_at is None or not facts.restore_known:
        return "unknown"
    if due <= facts.beat_started_at or due <= now - facts.retention:
        return "unknown"
    if facts.restored_at is not None and due <= facts.restored_at:
        return "unknown"
    return "bad"


# ---------------------------------------------------------------------------
# What to tell
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Reading:
    state: Literal["bad", "good", "unknown"]
    severity: Severity = "warning"
    #: Of a volume, for the text only.
    used_pct: float | None = None
    unreadable: bool = False


UNKNOWN: Final = Reading("unknown")
GOOD: Final = Reading("good")


@dataclass(frozen=True)
class State:
    bad_since: datetime | None = None
    critical_since: datetime | None = None
    good_since: datetime | None = None
    notified_severity: Severity | None = None
    notified_at: datetime | None = None
    last_checked_at: datetime | None = None


@dataclass(frozen=True)
class Problem:
    subjects: tuple[str, ...]
    severity: Severity
    #: False when it only repeats what was told before.
    is_new: bool


@dataclass(frozen=True)
class Decision:
    states: dict[str, State]
    problem: Problem | None
    recovered: bool


def observe(state: State, reading: Reading, now: datetime, *, group: Group) -> State:
    """The state after one more reading, before anything is told."""
    bad_since, critical_since = state.bad_since, state.critical_since
    good_since = state.good_since
    if state.last_checked_at is not None and now - state.last_checked_at > CHECK_GAP:
        good_since = None
        # How full a volume was meanwhile, nobody saw. The other readings
        # carry their own elapsed time: a backup is late by its schedule.
        if group == "disk":
            bad_since = critical_since = None
    if reading.state == "bad":
        good_since = None
        bad_since = bad_since or now
        critical_since = (critical_since or now) if reading.severity == "critical" else None
    elif reading.state == "good":
        good_since = good_since or now
        critical_since = None
        if state.notified_at is None:
            bad_since = None
    else:
        good_since = None
    return replace(
        state,
        bad_since=bad_since,
        critical_since=critical_since,
        good_since=good_since,
        last_checked_at=now,
    )


def forget_notice(state: State) -> State:
    """As if nobody had been told: the next run decides again."""
    return replace(state, notified_severity=None, notified_at=None)


def _lasting_severity(state: State, reading: Reading, now: datetime) -> Severity:
    """Critical only once it has been critical long enough to be told."""
    lasting = state.critical_since is not None and now - state.critical_since >= PROBLEM_HOLD
    return "critical" if reading.severity == "critical" and lasting else "warning"


def repeat_after(group: Group, severity: Severity) -> timedelta:
    """How soon a problem that goes on is told again."""
    if group == "tasks" or (group == "disk" and severity == "warning"):
        return REPEAT_WEEKLY
    return REPEAT_DAILY


def _told(state: State, severity: Severity, now: datetime) -> State:
    if (
        state.notified_severity == "critical"
        and state.notified_at is not None
        and now - state.notified_at < REPEAT_DAILY
    ):
        # Told as critical within the day and named again with others: when it
        # turns critical again that is not news yet.
        severity = "critical"
    return replace(state, notified_severity=severity, notified_at=now)


def decide(
    group: Group, states: Mapping[str, State], readings: Mapping[str, Reading], now: datetime
) -> Decision:
    """What to tell about one group. ``states`` holds what was known before."""
    after = {
        subject: observe(states.get(subject, State()), reading, now, group=group)
        for subject, reading in readings.items()
    }
    severities: dict[str, Severity] = {}
    new: list[str] = []
    repeat = False
    ended = False
    for subject, state in after.items():
        reading = readings[subject]
        if reading.state == "good" and state.notified_at is not None:
            if state.good_since is not None and now - state.good_since >= RECOVERY_HOLD:
                after[subject] = replace(forget_notice(state), bad_since=None)
                ended = True
        if reading.state != "bad":
            continue
        severity = severities[subject] = _lasting_severity(state, reading, now)
        if state.notified_at is None:
            if state.bad_since is not None and now - state.bad_since >= PROBLEM_HOLD:
                new.append(subject)
        elif severity == "critical" and state.notified_severity != "critical":
            new.append(subject)
        elif now - state.notified_at >= repeat_after(group, severity):
            repeat = True

    named = set(new)
    if repeat:
        # The others somebody was told about, so that they fall due together.
        named |= {s for s in severities if after[s].notified_at is not None}
    problem = None
    if named:
        subjects = tuple(sorted(named))
        worst: Severity = (
            "critical" if any(severities[s] == "critical" for s in subjects) else "warning"
        )
        for subject in subjects:
            after[subject] = _told(after[subject], severities[subject], now)
        problem = Problem(subjects, worst, is_new=bool(new))
    recovered = ended and all(state.notified_at is None for state in after.values())
    return Decision(after, problem, recovered)


__all__ = [
    "AUDIT_EXPORT",
    "BACKUP",
    "CHECK_GAP",
    "CLOCK_SLACK",
    "GOOD",
    "NOTICE_MAX_AGE",
    "NOTICE_RETENTION",
    "PROBLEM_HOLD",
    "RECOVERY_HOLD",
    "REPEAT_DAILY",
    "REPEAT_WEEKLY",
    "SOURCE_MATCH",
    "UNKNOWN",
    "Decision",
    "Group",
    "Problem",
    "Reading",
    "ScheduleFacts",
    "Severity",
    "State",
    "allowance_for",
    "decide",
    "disk_subject",
    "forget_notice",
    "group_of",
    "judge_schedule",
    "name_of",
    "observe",
    "repeat_after",
    "task_subject",
]
