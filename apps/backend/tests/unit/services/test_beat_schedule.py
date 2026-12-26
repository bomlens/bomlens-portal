# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Previous fire, period and wording data of beat entries."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from celery.schedules import crontab
from celery.schedules import schedule as interval

from services.beat_schedule import describe, next_crontab_fire, period_of, previous_fire


def at(*args: int) -> datetime:
    return datetime(*args, tzinfo=UTC)  # type: ignore[misc]


# 2026-12-26 is a Saturday.
NOW = at(2026, 12, 26, 12, 7, 30)


@pytest.mark.parametrize(
    ("entry", "previous", "period"),
    [
        (crontab(hour=0, minute=0), at(2026, 12, 26), timedelta(days=1)),
        (crontab(hour=13, minute=0), at(2026, 12, 25, 13), timedelta(days=1)),
        (crontab(minute=35), at(2026, 12, 26, 11, 35), timedelta(hours=1)),
        # Hours 0, 6, 12 and 18: 12:15 has not come yet at 12:07.
        (crontab(minute=15, hour="*/6"), at(2026, 12, 26, 6, 15), timedelta(hours=6)),
        (
            crontab(minute=40, hour=2, day_of_week="sun"),
            at(2026, 12, 20, 2, 40),
            timedelta(days=7),
        ),
        (crontab(minute=0, hour=3, day_of_month=1), at(2026, 12, 1, 3), timedelta(days=30)),
    ],
)
def test_the_previous_fire_of_a_crontab(
    entry: crontab, previous: datetime, period: timedelta
) -> None:
    assert previous_fire(entry, NOW) == previous
    assert period_of(entry, NOW) == period


def test_the_fire_of_this_very_minute_is_the_previous_one() -> None:
    assert previous_fire(crontab(hour=12, minute=7), NOW) == at(2026, 12, 26, 12, 7)


def test_the_next_fire_is_after_now() -> None:
    assert next_crontab_fire(crontab(hour=2, minute=45), NOW) == at(2026, 12, 27, 2, 45)


def test_an_interval_has_its_own_period_and_no_fields() -> None:
    entry = interval(timedelta(minutes=30))

    assert period_of(entry, NOW) == timedelta(minutes=30)
    assert describe(entry) == {"kind": "interval", "every_seconds": 1800}


def test_a_crontab_is_described_by_the_fields_it_was_written_with() -> None:
    assert describe(crontab(minute=15, hour="*/6")) == {
        "kind": "crontab",
        "minute": "15",
        "hour": "*/6",
        "day_of_week": "*",
        "day_of_month": "*",
        "month_of_year": "*",
    }
