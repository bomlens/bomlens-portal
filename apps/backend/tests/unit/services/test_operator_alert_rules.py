# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""When an operator alert is told, walked through in steps of five minutes."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import get_args

import pytest

from models.operator_alert import ALERT_GROUPS, ALERT_SEVERITIES
from services.operator_alert_rules import (
    CHECK_GAP,
    GOOD,
    UNKNOWN,
    Decision,
    Group,
    Reading,
    ScheduleFacts,
    Severity,
    State,
    allowance_for,
    decide,
    disk_subject,
    forget_notice,
    group_of,
    judge_schedule,
    name_of,
    task_subject,
)

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
STEP = timedelta(minutes=5)
MINUTE = timedelta(minutes=1)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)
WARNING = Reading("bad", "warning")
CRITICAL = Reading("bad", "critical")
A, B, C = disk_subject("workspace"), disk_subject("trivy_db"), disk_subject("root_fs")

Told = tuple[int, str, tuple[str, ...], str]


class Watch:
    """One group, checked every five minutes. ``told`` has a line per notice:
    the minute, what it was, the subjects and the severity."""

    def __init__(self, group: Group = "disk") -> None:
        self.group = group
        self.now = T0
        self.states: dict[str, State] = {}
        self.told: list[Told] = []
        self.last: Decision | None = None

    def check(self, readings: dict[str, Reading]) -> None:
        self.last = decide(self.group, self.states, readings, self.now)
        self.states = self.last.states
        minute = int((self.now - T0) / MINUTE)
        problem = self.last.problem
        if problem is not None:
            what = "new" if problem.is_new else "again"
            self.told.append((minute, what, problem.subjects, problem.severity))
        if self.last.recovered:
            self.told.append((minute, "recovered", (), ""))

    def run(
        self, length: timedelta, reading: Callable[[int], dict[str, Reading]] | dict[str, Reading]
    ) -> Watch:
        """Check for ``length``; ``reading`` is given the number of the check."""
        end = self.now + length
        number = 0
        while self.now < end:
            self.check(reading(number) if callable(reading) else reading)
            self.now += STEP
            number += 1
        return self


def alternating(*readings: Reading) -> Callable[[int], dict[str, Reading]]:
    return lambda number: {A: readings[number % len(readings)]}


# ---------------------------------------------------------------------------
# Holding before it is told
# ---------------------------------------------------------------------------


def test_the_names_are_the_ones_the_database_allows() -> None:
    assert get_args(Group) == ALERT_GROUPS
    assert get_args(Severity) == ALERT_SEVERITIES
    subjects = (A, "backup", "audit_export", task_subject("x"), "source_match")
    assert [group_of(s) for s in subjects] == [
        "disk",
        "backup",
        "audit_export",
        "tasks",
        "source_match",
    ]
    assert name_of(task_subject("daily")) == "daily"


def test_a_problem_is_told_after_fifteen_minutes_and_once() -> None:
    assert Watch().run(6 * HOUR, {A: CRITICAL}).told == [(15, "new", (A,), "critical")]


def test_a_problem_that_ends_before_fifteen_minutes_is_not_told() -> None:
    watch = Watch().run(15 * MINUTE, {A: WARNING}).run(2 * HOUR, {A: GOOD})
    assert watch.told == []


def test_a_reading_that_changes_every_time_is_not_told() -> None:
    assert Watch().run(DAY, alternating(CRITICAL, GOOD)).told == []


def test_changing_between_warning_and_critical_is_told_once() -> None:
    """A volume between 89.9% and 90.1%."""
    told = Watch().run(DAY, alternating(WARNING, CRITICAL)).told
    assert told == [(15, "new", (A,), "warning")]


def test_a_problem_told_once_is_not_told_again_when_it_changes_every_time() -> None:
    watch = Watch().run(20 * MINUTE, {A: CRITICAL}).run(DAY - HOUR, alternating(GOOD, CRITICAL))
    assert watch.told == [(15, "new", (A,), "critical")]


def test_critical_after_two_hours_of_warning_is_told_when_it_lasts() -> None:
    watch = Watch().run(2 * HOUR, {A: WARNING}).run(2 * HOUR, {A: CRITICAL})
    assert watch.told == [(15, "new", (A,), "warning"), (135, "new", (A,), "critical")]


def test_critical_for_less_than_fifteen_minutes_is_not_told_on_top_of_a_warning() -> None:
    watch = Watch().run(2 * HOUR, {A: WARNING}).run(15 * MINUTE, {A: CRITICAL})
    assert watch.run(2 * HOUR, {A: WARNING}).told == [(15, "new", (A,), "warning")]


def test_back_to_critical_within_a_day_is_not_told() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL}).run(HOUR, {A: WARNING}).run(20 * HOUR, {A: CRITICAL})
    assert watch.told == [(15, "new", (A,), "critical")]


# ---------------------------------------------------------------------------
# Unknown
# ---------------------------------------------------------------------------


def test_unknown_tells_nothing_and_ends_nothing() -> None:
    assert Watch().run(DAY, {A: UNKNOWN}).told == []
    watch = Watch().run(HOUR, {A: CRITICAL}).run(5 * HOUR, {A: UNKNOWN})
    assert watch.told == [(15, "new", (A,), "critical")]


def test_unknown_alone_does_not_fill_the_fifteen_minutes() -> None:
    watch = Watch().run(STEP, {A: CRITICAL}).run(HOUR, {A: UNKNOWN})
    assert watch.told == []
    # The problem was never seen to end, so it is told as soon as it is seen.
    assert watch.run(STEP, {A: CRITICAL}).told == [(65, "new", (A,), "critical")]


def test_unknown_starts_the_thirty_minutes_of_a_recovery_again() -> None:
    watch = Watch().run(20 * MINUTE, {A: CRITICAL})
    watch.run(2 * HOUR, alternating(GOOD, GOOD, GOOD, GOOD, GOOD, UNKNOWN))
    assert [what for _, what, _, _ in watch.told] == ["new"]
    assert watch.run(HOUR, {A: GOOD}).told[-1] == (170, "recovered", (), "")


# ---------------------------------------------------------------------------
# Recovery
# ---------------------------------------------------------------------------


def test_the_recovery_is_told_after_thirty_minutes_and_once() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL}).run(5 * HOUR, {A: GOOD})
    assert watch.told == [(15, "new", (A,), "critical"), (90, "recovered", (), "")]


def test_a_relapse_within_thirty_minutes_is_the_same_problem() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL}).run(30 * MINUTE, {A: GOOD})
    assert watch.run(HOUR, {A: CRITICAL}).told == [(15, "new", (A,), "critical")]


def test_a_relapse_after_the_recovery_is_a_new_problem() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL}).run(HOUR, {A: GOOD}).run(HOUR, {A: CRITICAL})
    assert [(minute, what) for minute, what, _, _ in watch.told] == [
        (15, "new"),
        (90, "recovered"),
        (135, "new"),
    ]


def test_nothing_is_told_about_the_end_of_what_was_never_told() -> None:
    assert Watch().run(10 * MINUTE, {A: CRITICAL}).run(HOUR, {A: GOOD}).told == []


def test_the_recovery_waits_for_the_last_of_the_group() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL, B: CRITICAL})
    watch.run(HOUR, {A: GOOD, B: CRITICAL})
    assert [what for _, what, _, _ in watch.told] == ["new"]
    # An unknown one is not over either.
    watch.run(HOUR, {A: GOOD, B: UNKNOWN})
    assert [what for _, what, _, _ in watch.told] == ["new"]
    assert watch.run(HOUR, {A: GOOD, B: GOOD}).told[1:] == [(210, "recovered", (), "")]


def test_a_relapse_is_told_while_another_problem_goes_on() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL, B: CRITICAL}).run(HOUR, {A: GOOD, B: CRITICAL})
    watch.run(HOUR, {A: CRITICAL, B: CRITICAL})
    assert watch.told == [(15, "new", (B, A), "critical"), (135, "new", (A,), "critical")]


def test_a_new_problem_is_told_while_another_goes_on() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL, B: GOOD}).run(HOUR, {A: CRITICAL, B: WARNING})
    assert watch.told[1:] == [(75, "new", (B,), "warning")]


def test_no_recovery_beside_a_new_problem_of_the_same_run() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL, B: GOOD}).run(15 * MINUTE, {A: GOOD, B: GOOD})
    watch.run(HOUR, {A: GOOD, B: CRITICAL})
    assert watch.told[1:] == [(90, "new", (B,), "critical")]


# ---------------------------------------------------------------------------
# One notice for a group
# ---------------------------------------------------------------------------


def test_what_is_new_in_one_run_is_one_notice() -> None:
    watch = Watch().run(HOUR, {A: WARNING, B: CRITICAL, C: GOOD})
    assert watch.told == [(15, "new", (B, A), "critical")]


# ---------------------------------------------------------------------------
# Again
# ---------------------------------------------------------------------------

_DAILY = [15, 15 + 24 * 60, 15 + 48 * 60]
_WEEKLY = [15, 15 + 7 * 24 * 60]


@pytest.mark.parametrize(
    ("group", "subject", "reading", "minutes"),
    [
        ("disk", A, CRITICAL, _DAILY),
        ("disk", A, WARNING, _WEEKLY),
        ("backup", "backup", WARNING, _DAILY),
        ("audit_export", "audit_export", WARNING, _DAILY),
        ("tasks", task_subject("daily"), WARNING, _WEEKLY),
    ],
)
def test_a_problem_that_goes_on_is_told_again(
    group: Group, subject: str, reading: Reading, minutes: list[int]
) -> None:
    length = minutes[-1] * MINUTE + HOUR
    told = Watch(group).run(length, {subject: reading}).told
    assert [(minute, what) for minute, what, _, _ in told] == [
        (minute, "again" if position else "new") for position, minute in enumerate(minutes)
    ]


def test_those_told_before_are_named_together_when_one_falls_due() -> None:
    watch = Watch().run(2 * HOUR, {A: CRITICAL, B: GOOD, C: GOOD})
    watch.run(26 * HOUR, {A: CRITICAL, B: CRITICAL, C: UNKNOWN})
    assert watch.told[2] == (15 + 24 * 60, "again", (B, A), "critical")
    # B is not due a day after its own notice any more.
    assert len(watch.told) == 3


def test_only_what_is_bad_now_is_named_again() -> None:
    watch = Watch().run(HOUR, {A: CRITICAL, B: CRITICAL})
    watch.now = T0 + 24 * HOUR
    watch.run(HOUR, {A: CRITICAL, B: UNKNOWN})
    assert watch.told[-1][1:3] == ("again", (A,))


def test_being_named_with_another_does_not_make_a_relapse_news() -> None:
    """A was told as critical two hours ago and is a warning now, when B falls
    due and takes A along. A turning critical again is still not news."""
    watch = Watch().run(HOUR, {A: GOOD, B: CRITICAL}).run(22 * HOUR, {A: GOOD, B: CRITICAL})
    watch.run(HOUR, {A: CRITICAL, B: CRITICAL}).run(HOUR, {A: WARNING, B: CRITICAL})
    assert [what for _, what, _, _ in watch.told] == ["new", "new", "again"]
    watch.run(5 * HOUR, {A: CRITICAL, B: CRITICAL})
    assert len(watch.told) == 3


# ---------------------------------------------------------------------------
# A pause between checks, and a notice nobody got
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("group", "subject", "told"),
    [("disk", A, []), ("backup", "backup", [1200]), ("tasks", task_subject("t"), [1200])],
)
def test_only_a_volume_is_timed_afresh_after_a_pause(
    group: Group, subject: str, told: list[int]
) -> None:
    watch = Watch(group).run(5 * MINUTE, {subject: CRITICAL})
    watch.now = T0 + 20 * HOUR
    watch.run(15 * MINUTE, {subject: CRITICAL})
    assert [minute for minute, _, _, _ in watch.told] == told
    watch.run(STEP, {subject: CRITICAL})
    assert len(watch.told) == 1


def test_a_pause_of_exactly_the_limit_changes_nothing() -> None:
    watch = Watch().run(STEP, {A: CRITICAL})
    watch.now = T0 + CHECK_GAP
    watch.check({A: CRITICAL})
    assert len(watch.told) == 1


@pytest.mark.parametrize(
    ("group", "subject"), [("disk", A), ("backup", "backup"), ("tasks", task_subject("t"))]
)
def test_a_recovery_is_timed_afresh_after_a_pause(group: Group, subject: str) -> None:
    watch = Watch(group).run(HOUR, {subject: CRITICAL}).run(10 * MINUTE, {subject: GOOD})
    watch.now += 2 * HOUR
    watch.run(30 * MINUTE, {subject: GOOD})
    assert len(watch.told) == 1
    watch.run(STEP, {subject: GOOD})
    assert watch.told[-1][1] == "recovered"


def test_a_notice_nobody_got_is_decided_again() -> None:
    watch = Watch("backup").run(20 * MINUTE, {"backup": WARNING})
    watch.states = {"backup": forget_notice(watch.states["backup"])}
    assert watch.run(STEP, {"backup": WARNING}).told[1:] == [(20, "new", ("backup",), "warning")]


# ---------------------------------------------------------------------------
# Is a beat entry late?
# ---------------------------------------------------------------------------

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
DUE = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
DAILY = ScheduleFacts(
    period=DAY,
    crontab_due=DUE,
    is_crontab=True,
    allowance=7 * HOUR,
    last_started_at=DUE - DAY,
    beat_started_at=NOW - 30 * DAY,
    restore_known=True,
    restored_at=None,
    retention=90 * DAY,
)
#: Every six hours; last ran 14 hours ago.
INTERVAL = replace(
    DAILY,
    period=6 * HOUR,
    crontab_due=None,
    is_crontab=False,
    last_started_at=NOW - 14 * HOUR,
)


def test_a_daily_run_that_did_not_start_is_bad() -> None:
    assert judge_schedule(DAILY, NOW) == "bad"
    assert judge_schedule(replace(DAILY, last_started_at=None), NOW) == "bad"


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"last_started_at": DUE + MINUTE}, "good"),
        # A worker's clock may be a little behind the database's.
        ({"last_started_at": DUE - 30 * timedelta(seconds=1)}, "good"),
        ({"last_started_at": DUE - 2 * MINUTE}, "bad"),
        # Due before this beat was up, or before the last restore.
        ({"beat_started_at": DUE + MINUTE}, "unknown"),
        ({"beat_started_at": DUE}, "unknown"),
        ({"beat_started_at": DUE - MINUTE}, "bad"),
        ({"beat_started_at": None}, "unknown"),
        ({"restored_at": DUE + MINUTE}, "unknown"),
        ({"restored_at": DUE - MINUTE}, "bad"),
        ({"restore_known": False}, "unknown"),
        # What the history says for certain needs neither.
        (
            {"last_started_at": DUE, "beat_started_at": None, "restore_known": False},
            "good",
        ),
        ({"retention": NOW - DUE}, "unknown"),
        ({"crontab_due": None}, "unknown"),
    ],
)
def test_what_a_crontab_entry_reads_as(change: dict[str, object], expected: str) -> None:
    assert judge_schedule(replace(DAILY, **change), NOW) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, "bad"),
        ({"last_started_at": NOW - 13 * HOUR}, "good"),
        ({"last_started_at": NOW - 13 * HOUR - MINUTE}, "bad"),
        ({"last_started_at": None}, "bad"),
        # Counted from the latest of the last run, beat's start and a restore.
        ({"beat_started_at": NOW - 13 * HOUR}, "unknown"),
        ({"beat_started_at": NOW - 13 * HOUR - MINUTE}, "bad"),
        ({"restored_at": NOW - 13 * HOUR}, "unknown"),
        ({"restored_at": NOW - 13 * HOUR - MINUTE, "last_started_at": None}, "bad"),
        ({"beat_started_at": None}, "unknown"),
        ({"beat_started_at": None, "last_started_at": None}, "unknown"),
        ({"restore_known": False}, "unknown"),
        ({"last_started_at": None, "retention": 20 * DAY}, "unknown"),
    ],
)
def test_what_an_interval_entry_reads_as(change: dict[str, object], expected: str) -> None:
    assert judge_schedule(replace(INTERVAL, **change), NOW) == expected  # type: ignore[arg-type]


def _walk(
    minutes: Sequence[int], entry: Callable[[datetime], ScheduleFacts]
) -> list[tuple[int, str]]:
    watch = Watch("tasks")
    for minute in minutes:
        watch.now = T0 + minute * MINUTE
        watch.check({"task:x": Reading(judge_schedule(entry(watch.now), watch.now))})
    return [(minute, what) for minute, what, _, _ in watch.told]


def _daily_at_noon(last: datetime) -> Callable[[datetime], ScheduleFacts]:
    allowance = allowance_for(DAY, HOUR)

    def facts(now: datetime) -> ScheduleFacts:
        days = (now - allowance - T0) // DAY
        return replace(
            DAILY, crontab_due=T0 + days * DAY, allowance=allowance, last_started_at=last
        )

    return facts


def test_a_daily_task_that_misses_three_days_is_told_once_and_never_recovers() -> None:
    told = _walk(range(0, 4 * 24 * 60, 5), _daily_at_noon(T0 - DAY))
    # Six hours of grace and the hour one task may hold the queue.
    assert told == [(7 * 60 + 15, "new")]


@pytest.mark.parametrize("late_by", [60, 7 * 60 - 1])
def test_a_daily_task_that_waited_for_the_queue_is_not_told(late_by: int) -> None:
    """Behind a backup of an hour, or as long as the allowance goes."""
    allowance = allowance_for(DAY, HOUR)

    def facts(now: datetime) -> ScheduleFacts:
        started = T0 + late_by * MINUTE
        last = started if now >= started else T0 - DAY
        days = (now - allowance - T0) // DAY
        return replace(
            DAILY, crontab_due=T0 + days * DAY, allowance=allowance, last_started_at=last
        )

    assert _walk(range(0, 24 * 60, 5), facts) == []


def test_an_hourly_task_that_stopped_is_told_once() -> None:
    allowance = allowance_for(HOUR, 45 * MINUTE)

    def facts(now: datetime) -> ScheduleFacts:
        hours = (now - allowance - T0) // HOUR
        return replace(
            DAILY,
            period=HOUR,
            crontab_due=T0 + hours * HOUR,
            allowance=allowance,
            last_started_at=T0 - HOUR,
        )

    # Fifteen minutes of grace, one task ahead in the queue, and the hold.
    assert _walk(range(0, 3 * 24 * 60, 5), facts) == [(15 + 45 + 15, "new")]
