# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""When a beat entry fires: the next time, the last time, and how often.

One place for the arithmetic, shared by the scheduled-tasks screen and by the
catalog health panels that show a "next refresh" time. Everything takes the
current time as an argument, so a test can pin it.

Celery's own ``remaining_estimate`` reads the wall clock inside, so the next
fire comes from ``remaining_delta``. It has no "previous fire" at all, which
is what deciding that a run is late needs; :func:`previous_fire` walks the
crontab's own field sets backwards. Schedules run in UTC
(``tasks.celery_app``).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from celery.schedules import crontab

#: A crontab that names a date which never occurs (31 April) is the only way
#: to search this far and find nothing.
_SEARCH_DAYS = 366 * 5


def is_crontab(schedule: Any) -> bool:
    return isinstance(schedule, crontab)


def next_crontab_fire(schedule: Any, now: datetime) -> datetime:
    start, delta, _ = schedule.remaining_delta(now)
    return cast(datetime, start + delta)


def previous_fire(schedule: crontab, now: datetime) -> datetime | None:
    """The latest time at or before ``now`` that the crontab names."""
    now = now.astimezone(UTC).replace(second=0, microsecond=0)
    hours = sorted(schedule.hour, reverse=True)
    minutes = sorted(schedule.minute, reverse=True)
    day = now.date()
    for _ in range(_SEARCH_DAYS):
        if (
            day.month in schedule.month_of_year
            and day.day in schedule.day_of_month
            and day.isoweekday() % 7 in schedule.day_of_week
        ):
            for hour in hours:
                for minute in minutes:
                    fire = datetime(day.year, day.month, day.day, hour, minute, tzinfo=UTC)
                    if fire <= now:
                        return fire
        day -= timedelta(days=1)
    return None


def period_of(schedule: Any, now: datetime) -> timedelta | None:
    """The gap between two fires.

    For a crontab, the gap before the latest one: every entry here is evenly
    spaced, and for one that is not the value is the gap that matters now.
    """
    if not is_crontab(schedule):
        return cast(timedelta, schedule.run_every)
    latest = previous_fire(schedule, now)
    if latest is None:
        return None
    before = previous_fire(schedule, latest - timedelta(minutes=1))
    return latest - before if before is not None else None


def describe(schedule: Any) -> dict[str, Any]:
    """The schedule as data, for a client to word in its own language."""
    if not is_crontab(schedule):
        return {"kind": "interval", "every_seconds": int(schedule.run_every.total_seconds())}
    return {
        "kind": "crontab",
        "minute": str(schedule._orig_minute),
        "hour": str(schedule._orig_hour),
        "day_of_week": str(schedule._orig_day_of_week),
        "day_of_month": str(schedule._orig_day_of_month),
        "month_of_year": str(schedule._orig_month_of_year),
    }


def beat_schedule() -> Mapping[str, Mapping[str, Any]]:
    """The live schedule, as this process built it.

    Imported lazily so a broken Celery bootstrap costs the field that asked,
    not the import of the module that holds it.
    """
    from tasks.celery_app import celery_app

    return cast("Mapping[str, Mapping[str, Any]]", celery_app.conf.beat_schedule)


def next_fire_of_entry(name: str, now: datetime) -> datetime | None:
    """Next fire of a crontab entry, or ``None`` when there is no such entry."""
    entry = beat_schedule().get(name)
    if not entry:
        return None
    return next_crontab_fire(entry["schedule"], now)


__all__ = [
    "beat_schedule",
    "describe",
    "is_crontab",
    "next_crontab_fire",
    "next_fire_of_entry",
    "period_of",
    "previous_fire",
]
