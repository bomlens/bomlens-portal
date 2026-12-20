# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-13: the repost schedule, the task limits, the retry wait and the
helpers a re-evaluation reads from a stored verdict. No database."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import inspect as sa_inspect

from models import Base
from models.gate_verdict import GateVerdict
from services.gate_verdict_posting import (
    SETTLE_SECONDS,
    carried_rejection_codes,
    pinned_scan_id,
)
from services.gate_verdict_reevaluation import RETRY_MAX_SECONDS, retry_wait_seconds
from services.gate_verdict_triggers import REEVALUATE_TASK, WATCHED_TABLES


def test_the_repost_is_on_the_beat_schedule_every_five_minutes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import timedelta

    import core.config as config
    from tasks.celery_app import GATE_VERDICT_REPOST_BEAT_ENTRY_NAME, celery_app

    entry = celery_app.conf.beat_schedule[GATE_VERDICT_REPOST_BEAT_ENTRY_NAME]
    assert entry["task"] == config.GATE_VERDICT_REPOST_TASK == "trustedoss.gate_verdict_repost"
    schedule = entry["schedule"]
    assert getattr(schedule, "run_every", schedule) == timedelta(minutes=5)
    # So the setting is honoured as it stands, with no configuration error.
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    assert config.gate_verdicts_enabled() is True
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    assert config.gate_verdicts_enabled() is False


def test_both_tasks_are_registered_with_their_own_time_limits() -> None:
    """Their own ``task_annotations`` entries, not the fallback provider: a
    ``"*"`` key would override them whatever the order (celery resolves the
    name match and the ``"*"`` match separately and applies ``"*"`` last)."""
    from core.config import default_task_soft_time_limit_seconds
    from tasks.celery_app import (
        _TASK_ANNOTATIONS,
        GATE_VERDICT_TASK_TIME_LIMITS,
        celery_app,
    )
    from tests.unit.test_celery_app import _register_tasks_the_way_a_worker_would

    _register_tasks_the_way_a_worker_would()
    assert not any(isinstance(p, dict) and "*" in p for p in _TASK_ANNOTATIONS)
    for name in ("trustedoss.gate_verdict_repost", REEVALUATE_TASK):
        task = celery_app.tasks[name]
        assert (task.time_limit, task.soft_time_limit) == (
            GATE_VERDICT_TASK_TIME_LIMITS["time_limit"],
            GATE_VERDICT_TASK_TIME_LIMITS["soft_time_limit"],
        )
        assert task.soft_time_limit != default_task_soft_time_limit_seconds()
    # The run stops starting heads well before the soft limit.
    from services.gate_verdict_reevaluation import RUN_SECONDS

    assert RUN_SECONDS + 30 < GATE_VERDICT_TASK_TIME_LIMITS["soft_time_limit"]


def test_both_tasks_go_to_the_default_queue() -> None:
    from tasks.celery_app import _DEFAULT_QUEUE, celery_app

    for name in ("trustedoss.gate_verdict_repost", REEVALUATE_TASK):
        route = celery_app.amqp.router.route({}, name)
        assert route["queue"].name == _DEFAULT_QUEUE


@pytest.mark.parametrize(
    ("attempts", "wait"),
    [
        (0, SETTLE_SECONDS),
        (1, SETTLE_SECONDS),
        (2, 2 * SETTLE_SECONDS),
        (3, 4 * SETTLE_SECONDS),
        (7, 64 * SETTLE_SECONDS),
        (8, RETRY_MAX_SECONDS),
        (10_000, RETRY_MAX_SECONDS),
    ],
)
def test_the_retry_wait_doubles_from_the_settle_window(attempts: int, wait: int) -> None:
    assert retry_wait_seconds(attempts) == wait


def test_the_refused_upload_note_is_read_back() -> None:
    assert carried_rejection_codes(None) == []
    assert carried_rejection_codes("Passed") == []
    assert carried_rejection_codes(
        "Blocked: sca no completed run. Upload refused: HTTP 413, 429"
    ) == [
        413,
        429,
    ]
    assert carried_rejection_codes("Upload refused: HTTP 413. Passed") == []


def test_the_pinned_scan_is_the_sca_check_scan() -> None:
    scan = uuid.uuid4()
    verdict = GateVerdict(
        checks=[
            {"check_type": "sast", "scan_id": None},
            {"check_type": "sca", "scan_id": str(scan)},
        ]
    )
    assert pinned_scan_id(verdict) == scan
    assert pinned_scan_id(GateVerdict(checks=[{"check_type": "sca", "scan_id": None}])) is None
    assert pinned_scan_id(GateVerdict(checks=[])) is None


def test_the_watched_tables_and_columns_exist() -> None:
    """One vocabulary (hardening rule 2): every watched table is a model's,
    and every column named for its project and fields is one of its columns."""
    tables = {str(mapper.class_.__tablename__): mapper for mapper in Base.registry.mappers}
    for table, watch in WATCHED_TABLES.items():
        assert table in tables, table
        columns = {c.key for c in sa_inspect(tables[table].class_).column_attrs}
        if watch.project_column is not None:
            assert watch.project_column in columns, (table, watch.project_column)
        for name in watch.fields or ():
            assert name in columns, (table, name)
