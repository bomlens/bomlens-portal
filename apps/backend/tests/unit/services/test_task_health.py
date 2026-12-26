# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The state of a scheduled task, combination by combination."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from models.sync_state import SKIPPED_REASON_VALUES
from services.task_health import (
    SKIPPED_ATTENTION,
    SKIPPED_NORMAL,
    SKIPPED_OFF,
    CauseFacts,
    Facts,
    LastRun,
    grace_for,
    judge,
    late_cause,
    skipped_needs_attention,
)

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)
FIVE = timedelta(minutes=5)
SEC = timedelta(seconds=1)


def ran(ago: timedelta, outcome: str | None = "succeeded", reason: str | None = None) -> LastRun:
    return LastRun(NOW - ago, outcome, reason)


def interval(last: LastRun | None, *, started: timedelta | None = DAY, **over: object) -> Facts:
    facts = Facts(
        period=FIVE,
        previous_due=None,
        is_crontab=False,
        last_run=last,
        time_limit=timedelta(hours=1),
        beat_readable=True,
        beat_started_at=NOW - started if started is not None else None,
        retention=timedelta(days=90),
    )
    return replace(facts, **over)


def daily(
    last: LastRun | None, *, due_ago: timedelta = timedelta(hours=10), **over: object
) -> Facts:
    facts = interval(last, started=timedelta(days=30), period=DAY)
    return replace(facts, is_crontab=True, previous_due=NOW - due_ago, **over)


@pytest.mark.parametrize(
    ("period", "grace"),
    [
        (FIVE, timedelta(minutes=10)),
        (timedelta(hours=1), timedelta(minutes=15)),
        (DAY, timedelta(hours=6)),
        (timedelta(days=7), timedelta(hours=6)),
    ],
)
def test_the_grace_follows_the_period_between_its_bounds(
    period: timedelta, grace: timedelta
) -> None:
    assert grace_for(period) == grace


@pytest.mark.parametrize(
    ("outcome", "reason", "state", "attention"),
    [
        ("succeeded", None, "ok", False),
        ("failed", None, "failed", True),
        ("retrying", None, "retrying", True),
        ("interrupted", None, "interrupted", True),
        ("skipped", "disabled", "off", False),
        ("skipped", "not_configured", "off", False),
        ("skipped", "refresh_disabled", "skipped", False),
        ("skipped", "empty_catalog", "skipped", False),
        ("skipped", "feed_unavailable", "skipped", True),
        ("skipped", "trivy_timeout", "skipped", True),
        ("skipped", "unexpected:KeyError", "skipped", True),
        ("skipped", "a_reason_added_later", "skipped", True),
    ],
)
@pytest.mark.parametrize("make", [interval, daily], ids=["interval", "crontab"])
def test_an_on_time_run_shows_how_it_ended(
    make: object, outcome: str, reason: str | None, state: str, attention: bool
) -> None:
    verdict = judge(make(ran(timedelta(minutes=2), outcome, reason)), NOW)  # type: ignore[operator]

    assert (verdict.state, verdict.needs_attention) == (state, attention)


@pytest.mark.parametrize("make", [interval, daily], ids=["interval", "crontab"])
def test_an_open_row_is_running_until_its_time_limit_then_stalled(make: object) -> None:
    limit = timedelta(hours=1)
    just_in = make(ran(limit + 60 * SEC, None))  # type: ignore[operator]
    just_over = make(ran(limit + 61 * SEC, None))  # type: ignore[operator]

    assert judge(just_in, NOW).state == "running"
    assert judge(just_over, NOW).state == "stalled"
    assert judge(just_over, NOW).needs_attention


def test_a_run_after_an_interrupted_one_needs_a_look_while_it_runs() -> None:
    open_run = replace(ran(timedelta(minutes=2), None), after_interrupted=True)

    verdict = judge(interval(open_run), NOW)

    assert (verdict.state, verdict.needs_attention) == ("running", True)
    assert not judge(interval(ran(timedelta(minutes=2), None)), NOW).needs_attention


def test_an_interval_entry_is_late_after_the_period_and_the_grace() -> None:
    edge = FIVE + grace_for(FIVE)

    assert judge(interval(ran(edge)), NOW).state == "ok"
    late = judge(interval(ran(edge + SEC)), NOW)
    assert (late.state, late.due_at) == ("late", NOW - grace_for(FIVE) - SEC)


def test_an_interval_counts_again_from_a_beat_restart() -> None:
    old = ran(timedelta(days=2))

    assert judge(interval(old, started=timedelta(minutes=14)), NOW).state == "ok"
    assert judge(interval(old, started=timedelta(minutes=16)), NOW).state == "late"


def test_a_crontab_entry_is_late_after_its_time_and_the_grace() -> None:
    grace = grace_for(DAY)
    old = ran(timedelta(days=2))

    assert judge(daily(old, due_ago=grace), NOW).state == "ok"
    assert judge(daily(old, due_ago=grace + SEC), NOW).state == "late"


def test_a_crontab_run_started_just_before_its_time_counts() -> None:
    due_ago = timedelta(hours=10)

    assert judge(daily(ran(due_ago + 60 * SEC), due_ago=due_ago), NOW).state == "ok"
    assert judge(daily(ran(due_ago + 61 * SEC), due_ago=due_ago), NOW).state == "late"


def test_a_deploy_after_the_crontab_time_is_not_late() -> None:
    facts = daily(ran(timedelta(days=2)), due_ago=timedelta(hours=10))
    after_due = replace(facts, beat_started_at=NOW - timedelta(hours=9))
    before_due = replace(facts, beat_started_at=NOW - timedelta(hours=11))

    assert judge(after_due, NOW).state == "ok"
    assert judge(before_due, NOW).state == "late"


@pytest.mark.parametrize("make", [interval, daily], ids=["interval", "crontab"])
def test_a_new_entry_right_after_a_deploy_has_not_run(make: object) -> None:
    facts = replace(make(None), beat_started_at=NOW - SEC)  # type: ignore[operator]

    verdict = judge(facts, NOW)

    assert (verdict.state, verdict.needs_attention) == ("never_ran", False)


def test_a_new_entry_that_beat_should_have_sent_is_late() -> None:
    assert judge(daily(None), NOW).state == "late"
    assert judge(interval(None), NOW).state == "late"


def test_a_row_that_retention_may_have_removed_is_not_called_late() -> None:
    weekly = replace(
        daily(None, due_ago=timedelta(days=4)),
        period=timedelta(days=7),
        retention=timedelta(days=3),
    )

    assert judge(weekly, NOW).state == "unknown"
    assert judge(replace(weekly, retention=timedelta(days=5)), NOW).state == "late"


@pytest.mark.parametrize("make", [interval, daily], ids=["interval", "crontab"])
def test_without_the_beat_start_an_overdue_run_is_unknown_not_late(make: object) -> None:
    old = ran(timedelta(days=2))
    flushed = replace(make(old), beat_started_at=None)  # type: ignore[operator]
    unreadable = replace(flushed, beat_readable=False)

    for facts in (flushed, unreadable):
        verdict = judge(facts, NOW)
        assert (verdict.state, verdict.needs_attention) == ("unknown", True)


@pytest.mark.parametrize("make", [interval, daily], ids=["interval", "crontab"])
def test_unreadable_redis_keeps_what_the_rows_prove(make: object) -> None:
    on_time = replace(
        make(ran(timedelta(minutes=2))),  # type: ignore[operator]
        beat_readable=False,
        beat_started_at=None,
    )

    assert judge(on_time, NOW).state == "ok"
    assert judge(replace(on_time, last_run=None), NOW).state == "unknown"


def cause(**over: object) -> CauseFacts:
    facts = CauseFacts(
        published_at=NOW - SEC,
        entry_published_at=NOW - SEC,
        stale_after=timedelta(minutes=15),
        queue_length=0,
        has_consumer=True,
    )
    return replace(facts, **over)


@pytest.mark.parametrize(
    ("facts", "expected"),
    [
        (cause(published_at=None), "beat_not_publishing"),
        (cause(published_at=NOW - timedelta(minutes=15, seconds=1)), "beat_not_publishing"),
        (cause(published_at=NOW - timedelta(minutes=15)), "no_record"),
        (cause(entry_published_at=None), "not_published"),
        (cause(entry_published_at=NOW - timedelta(minutes=30)), "not_published"),
        (cause(has_consumer=False, queue_length=3), "no_worker"),
        (cause(has_consumer=None, queue_length=3), "queue_backlog"),
        (cause(queue_length=1), "queue_backlog"),
        (cause(queue_length=None), "queue_unknown"),
        (cause(), "no_record"),
    ],
)
def test_the_cause_says_only_what_is_certain(facts: CauseFacts, expected: str) -> None:
    assert late_cause(facts, NOW - timedelta(minutes=20), NOW) == expected


def test_every_skip_reason_is_classified_once() -> None:
    classes = [SKIPPED_OFF, SKIPPED_NORMAL, SKIPPED_ATTENTION]

    for reason in SKIPPED_REASON_VALUES:
        assert sum(reason in c for c in classes) == 1, reason
    assert not (SKIPPED_OFF & SKIPPED_NORMAL)
    assert not (SKIPPED_OFF & SKIPPED_ATTENTION)
    assert not (SKIPPED_NORMAL & SKIPPED_ATTENTION)
    assert skipped_needs_attention("unexpected:ValueError")


def test_the_skip_reasons_written_as_literals_are_known() -> None:
    """Reasons a task writes without the shared constant."""
    for reason in ("disabled", "metrics_disabled", "empty_catalog", "locked_or_not_succeeded"):
        assert not skipped_needs_attention(reason), reason
    for reason in ("sbom_file_missing", "trivy_failed", "go_stdlib_rewrite_failed"):
        assert skipped_needs_attention(reason), reason


def test_a_retry_that_never_came_is_not_shown_as_in_progress() -> None:
    waiting = judge(interval(ran(timedelta(minutes=30), "retrying"), period=DAY), NOW)
    gone = judge(interval(ran(timedelta(hours=3), "retrying"), period=DAY), NOW)

    assert (waiting.state, gone.state, gone.needs_attention) == ("retrying", "failed", True)
