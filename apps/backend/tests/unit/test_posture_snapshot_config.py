# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Settings, schedule and vocabulary of the posture snapshots (unit 5-02).

* ``POSTURE_SNAPSHOTS_ENABLED`` is on unless a value other than the four
  spellings sets it, and is read at call time (rule #11).
* ``POSTURE_SNAPSHOT_RETENTION_DAYS``: 1,095 by default, never fewer than 400
  days; a value below the minimum falls back to the default.
* The two tasks are registered and scheduled as the module says.
* The state vocabulary and the CHECKs of migration 0140 equal the model's
  (rule 2).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
import sqlalchemy as sa
from celery.schedules import crontab

from core.config import (
    POSTURE_SNAPSHOT_RETENTION_MIN_DAYS,
    posture_snapshot_retention_days,
    posture_snapshots_enabled,
)
from models.posture_snapshot import POSTURE_SNAPSHOT_STATE_VALUES, PostureDailySnapshot
from tasks.celery_app import _TASK_INCLUDES, _build_beat_schedule

MIGRATION = (
    Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0140_posture_daily_snapshots.py"
)


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("posture_daily_snapshots_0140", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_switch_is_on_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("POSTURE_SNAPSHOTS_ENABLED", raising=False)
    assert posture_snapshots_enabled() is True


@pytest.mark.parametrize("value", ["true", "TRUE", " 1 ", "yes", "on"])
def test_four_spellings_turn_it_on(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", value)
    assert posture_snapshots_enabled() is True


@pytest.mark.parametrize("value", ["", "false", "0", "no", "off", "enabled", "2"])
def test_anything_else_turns_it_off(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", value)
    assert posture_snapshots_enabled() is False


def test_the_switch_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", "true")
    assert posture_snapshots_enabled() is True
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", "false")
    assert posture_snapshots_enabled() is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, 1095),
        ("", 1095),
        ("junk", 1095),
        ("400", 400),
        ("730", 730),
        ("399", 1095),
        ("0", 1095),
        ("-5", 1095),
        ("3650", 3650),
        ("99999", 3650),
    ],
)
def test_retention_days(monkeypatch: pytest.MonkeyPatch, value: str | None, expected: int) -> None:
    if value is None:
        monkeypatch.delenv("POSTURE_SNAPSHOT_RETENTION_DAYS", raising=False)
    else:
        monkeypatch.setenv("POSTURE_SNAPSHOT_RETENTION_DAYS", value)
    assert posture_snapshot_retention_days() == expected


def test_the_retention_minimum_is_the_plan_s() -> None:
    """D5-7: at least 400 days, longer than a yearly comparison needs."""
    assert POSTURE_SNAPSHOT_RETENTION_MIN_DAYS == 400


def test_both_tasks_are_registered_and_scheduled() -> None:
    assert "tasks.posture_snapshot" in _TASK_INCLUDES
    schedule = _build_beat_schedule()
    hourly = schedule["posture-snapshot-hourly"]
    daily = schedule["posture-snapshot-retention-daily"]
    assert hourly["task"] == "trustedoss.posture_snapshot"
    assert daily["task"] == "trustedoss.posture_snapshot_retention"
    assert hourly["schedule"] == crontab(minute=48)
    assert daily["schedule"] == crontab(minute=30, hour=4)
    from tasks.posture_snapshot import (
        POSTURE_SNAPSHOT_RETENTION_TASK,
        POSTURE_SNAPSHOT_TASK,
        posture_snapshot_retention_task,
        posture_snapshot_task,
    )

    assert posture_snapshot_task.name == POSTURE_SNAPSHOT_TASK == hourly["task"]
    assert posture_snapshot_retention_task.name == POSTURE_SNAPSHOT_RETENTION_TASK == daily["task"]


def test_the_sweep_budget_fits_the_hour_and_the_time_limit() -> None:
    from core.config import default_task_soft_time_limit_seconds
    from services.posture_snapshot_service import SWEEP_BUDGET_SECONDS

    assert SWEEP_BUDGET_SECONDS < default_task_soft_time_limit_seconds()
    assert SWEEP_BUDGET_SECONDS < 3600


def test_the_migration_s_vocabulary_is_the_model_s() -> None:
    module = _migration()
    assert module._STATES == POSTURE_SNAPSHOT_STATE_VALUES
    table = PostureDailySnapshot.__table__
    assert isinstance(table, sa.Table)
    model_checks = {
        c.name: str(c.sqltext) for c in table.constraints if isinstance(c, sa.CheckConstraint)
    }
    assert set(module.CHECKS) == set(model_checks)
    for name, condition in module.CHECKS.items():
        assert " ".join(condition.split()) == " ".join(model_checks[name].split()), name
    assert module.down_revision == "0139" and module.revision == "0140"
