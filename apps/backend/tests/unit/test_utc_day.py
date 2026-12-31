# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""tests/_utc_day.py: an integration test never starts just before midnight."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests import _utc_day


@pytest.mark.parametrize(
    ("clock", "expected"),
    [
        ("00:00:00", 5.0),
        ("00:00:04", 1.0),
        ("00:00:05", 0.0),
        ("12:00:00", 0.0),
        ("23:58:29", 0.0),
        ("23:58:30", 95.0),
        ("23:59:59", 6.0),
    ],
)
def test_the_wait_ends_after_midnight(clock: str, expected: float) -> None:
    now = datetime.fromisoformat(f"2026-12-31T{clock}+00:00")
    assert _utc_day.seconds_to_wait(now) == expected
    later = now + timedelta(seconds=expected)
    assert _utc_day.seconds_to_wait(later) == 0.0
    assert (later + _utc_day.ROOM - timedelta(seconds=1)).date() == later.date()


@pytest.mark.parametrize(("clock", "expected"), [((23, 59, 50), [15.0]), ((12, 0, 0), [])])
def test_it_sleeps_only_near_midnight(
    monkeypatch: pytest.MonkeyPatch, clock: tuple[int, int, int], expected: list[float]
) -> None:
    waited: list[float] = []

    class Clock(datetime):
        @classmethod
        def now(cls, tz: object = None) -> datetime:  # type: ignore[override]
            return datetime(2026, 12, 31, *clock, tzinfo=UTC)

    monkeypatch.setattr(_utc_day, "datetime", Clock)
    monkeypatch.setattr("tests._utc_day.time.sleep", waited.append)
    _utc_day.wait_out_midnight()
    assert waited == expected


def test_every_integration_test_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.integration import conftest

    fixture: Any = conftest._stay_in_one_utc_day
    marker = fixture._fixture_function_marker
    assert (marker.autouse, marker.scope) == (True, "function")
    called: list[bool] = []
    monkeypatch.setattr(conftest, "wait_out_midnight", lambda: called.append(True))
    fixture.__wrapped__()
    assert called == [True]
