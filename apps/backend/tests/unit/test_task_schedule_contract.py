# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``tests/contracts/task-schedules.json`` against what the backend does.

The screen holds a sentence per beat entry and a label per state, cause and
reason. Its catalog test compares those with the same file, so an entry added
to the schedule without a sentence fails on one side or the other.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, get_args

from schemas.admin_tasks import LateCause, RunOutcome, TaskState
from services.admin_task_service import RUN_OUTCOME_FILTERS
from services.task_health import (
    BEAT_STATES,
    LATE_CAUSES,
    SKIPPED_ATTENTION,
    SKIPPED_NORMAL,
    SKIPPED_OFF,
    TASK_STATES,
)

CONTRACT = Path(__file__).resolve().parents[4] / "tests" / "contracts" / "task-schedules.json"


def contract() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(CONTRACT.read_text())
    return loaded


def test_every_beat_entry_is_listed() -> None:
    from tasks.celery_app import _base_beat_schedule

    # The engine reaper is scheduled only when the engine is in use.
    entries = set(_base_beat_schedule()) | {"bomlens-engine-reaper-five-minutely"}

    assert set(contract()["schedules"]) == entries


def test_the_engine_reaper_entry_keeps_that_name(monkeypatch: Any) -> None:
    from tasks import celery_app

    monkeypatch.setenv("SCAN_ENGINE", "bomlens")

    assert set(celery_app._build_beat_schedule()) == set(contract()["schedules"])


def test_the_vocabularies_match_the_api() -> None:
    held = contract()

    assert tuple(held["states"]) == TASK_STATES == get_args(TaskState)
    assert tuple(held["late_causes"]) == LATE_CAUSES == get_args(LateCause)
    assert tuple(held["run_outcomes"]) == RUN_OUTCOME_FILTERS
    assert set(held["run_outcomes"]) == set(get_args(RunOutcome))
    assert set(held["skipped_off"]) == SKIPPED_OFF
    assert set(held["skipped_normal"]) == SKIPPED_NORMAL
    assert set(held["skipped_attention"]) == SKIPPED_ATTENTION


def test_the_scheduler_states_are_the_contract_ones() -> None:
    from typing import get_args

    from schemas.admin_tasks import BeatStatusOut

    assert list(BEAT_STATES) == contract()["beat_states"]
    assert list(get_args(BeatStatusOut.model_fields["state"].annotation)) == list(BEAT_STATES)


def test_enough_runs_are_read_to_reach_one_past_its_limit() -> None:
    """Runs that never end must show, however often the entry is sent."""
    from datetime import UTC, datetime
    from math import ceil

    from services.admin_task_service import RECENT_RUNS, _time_limit
    from services.beat_schedule import beat_schedule, period_of

    now = datetime.now(UTC)
    needed = {}
    for name, entry in beat_schedule().items():
        period = period_of(entry["schedule"], now)
        assert period is not None, name
        # The newest, one per period until the limit, and the one beyond it.
        needed[name] = ceil(_time_limit(str(entry["task"])) / period) + 2

    assert needed
    assert max(needed.values()) <= RECENT_RUNS, needed
