# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Keep a test inside one UTC day.

Services store "today" from the clock of the process or of the database, and
tests compare it with a day they read themselves. A test that runs across
00:00 UTC reads two different days and fails although nothing is wrong. The
clocks are real ones, the database's included, so they cannot be frozen.
Instead a test that would start in the last moments of a day starts in the
next one. The comparisons stay exact.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

#: More than the slowest integration test has needed on CI (70 s).
ROOM = timedelta(seconds=90)
#: The database's clock may be a little behind this one.
SETTLE = timedelta(seconds=5)


def seconds_to_wait(now: datetime) -> float:
    """How long to wait at ``now`` (aware, UTC) before a test may start."""
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if now < midnight + SETTLE:
        return (midnight + SETTLE - now).total_seconds()
    tomorrow = midnight + timedelta(days=1)
    if now >= tomorrow - ROOM:
        return (tomorrow + SETTLE - now).total_seconds()
    return 0.0


def wait_out_midnight() -> None:
    wait = seconds_to_wait(datetime.now(tz=UTC))
    if wait > 0:
        time.sleep(wait)
