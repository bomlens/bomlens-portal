# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-13: the repost schedule, the task limits, the retry wait and the
helpers a re-evaluation reads from a stored verdict. No database."""

from __future__ import annotations

import uuid
from typing import Any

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
    assert carried_rejection_codes("차단: sca 완료된 실행 없음. 업로드 거절: HTTP 413") == [413]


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
        for column in (watch.project_column, watch.group_column, watch.organization_column):
            if column is not None:
                assert column in columns, (table, column)
        for name in watch.fields or ():
            assert name in columns, (table, name)


def test_a_chunk_with_heads_left_sends_the_next_from_its_last_head(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The trigger task re-sends itself with the cursor after the last head
    it started, and only when heads are left."""
    from services.gate_verdict_reevaluation import HeadKey, RunSummary
    from services.gate_verdict_triggers import REEVALUATE_TASK
    from tasks import gate_verdict_repost

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setattr(gate_verdict_repost, "gate_verdicts_enabled", lambda: True)
    last = HeadKey(uuid.uuid4(), "a" * 40, "bomlens/gate")
    summaries = [RunSummary(remaining=[last], last=last), RunSummary(remaining=[], last=last)]
    seen: list[tuple[Any, Any]] = []

    async def fake(ids: Any, cursor: Any, *_: Any) -> tuple[RunSummary, Any]:
        seen.append((ids, cursor))
        return summaries.pop(0), ids

    sent: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(gate_verdict_repost, "_reevaluate", fake)
    from tasks.celery_app import celery_app

    monkeypatch.setattr(
        celery_app,
        "send_task",
        lambda name, kwargs: sent.append((name, kwargs)),
    )
    project = str(last.project_id)

    first = gate_verdict_repost.gate_verdict_reevaluate_task.run(project_ids=[project], cause="x")
    assert first["continued"] is True
    assert sent == [
        (REEVALUATE_TASK, {"project_ids": [project], "cause": "x", "after": last.as_list()})
    ]
    second = gate_verdict_repost.gate_verdict_reevaluate_task.run(
        project_ids=[project], cause="x", after=last.as_list()
    )
    assert second["continued"] is False and len(sent) == 1
    assert seen[1][1] == last


def test_the_merged_task_takes_the_pending_set_and_resolves_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``pending=True``: what the merged requests reached, and the next
    chunk carries the projects the groups resolved to, not the groups."""
    import uuid

    from services.gate_verdict_reevaluation import HeadKey, RunSummary
    from tasks import gate_verdict_repost
    from tasks.celery_app import celery_app

    group, project = uuid.uuid4(), uuid.uuid4()
    monkeypatch.setattr(gate_verdict_repost, "gate_verdicts_enabled", lambda: True)
    monkeypatch.setattr(
        gate_verdict_repost,
        "take_pending",
        lambda run_id: {
            "project_ids": [],
            "group_ids": [str(group)],
            "organization_ids": [],
            "cause": "gate_policies_write",
        },
    )
    seen: list[tuple[Any, ...]] = []
    last = HeadKey(project, "b" * 40, "bomlens/gate")

    async def fake(ids: Any, cursor: Any, cause: Any, groups: Any, orgs: Any) -> Any:
        seen.append((ids, cause, groups, orgs))
        return RunSummary(remaining=[last], last=last), [project]

    sent: list[dict[str, Any]] = []
    finished: list[str] = []
    monkeypatch.setattr(gate_verdict_repost, "_reevaluate", fake)
    monkeypatch.setattr(gate_verdict_repost, "finish_pending", finished.append)
    monkeypatch.setattr(celery_app, "send_task", lambda name, kwargs: sent.append(kwargs))

    gate_verdict_repost.gate_verdict_reevaluate_task.run(pending=True)

    assert finished == ["local"]
    assert seen == [([], "gate_policies_write", [group], [])]
    assert sent == [
        {"project_ids": [str(project)], "cause": "gate_policies_write", "after": last.as_list()}
    ]


def test_the_merged_task_with_nothing_pending_does_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks import gate_verdict_repost

    monkeypatch.setattr(gate_verdict_repost, "gate_verdicts_enabled", lambda: True)
    monkeypatch.setattr(gate_verdict_repost, "take_pending", lambda run_id: None)
    monkeypatch.setattr(gate_verdict_repost, "finish_pending", lambda run_id: None)

    def never(*_: Any) -> Any:
        raise AssertionError("nothing to run")

    monkeypatch.setattr(gate_verdict_repost, "_reevaluate", never)
    assert gate_verdict_repost.gate_verdict_reevaluate_task.run(pending=True) == {
        "enabled": True,
        "pending": "empty",
    }


def test_the_repost_run_notes_when_it_finished(monkeypatch: pytest.MonkeyPatch) -> None:
    from services.gate_verdict_reevaluation import RunSummary
    from tasks import gate_verdict_repost

    monkeypatch.setattr(gate_verdict_repost, "gate_verdicts_enabled", lambda: True)

    async def sweep() -> RunSummary:
        return RunSummary()

    noted: list[Any] = []
    monkeypatch.setattr(gate_verdict_repost, "_sweep", sweep)
    monkeypatch.setattr(gate_verdict_repost, "record_repost_run", noted.append)
    gate_verdict_repost.gate_verdict_repost_task.run()
    assert len(noted) == 1 and noted[0].tzinfo is not None


def test_a_merged_run_that_fails_leaves_its_work_taken_but_unfinished(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verification 1: the processing keys go only once the run did its
    work; a run that raises (or a worker that dies) leaves them for the
    task the broker delivers again, under the same task id."""
    from tasks import gate_verdict_repost

    monkeypatch.setattr(gate_verdict_repost, "gate_verdicts_enabled", lambda: True)
    taken: list[str] = []
    finished: list[str] = []

    def take(run_id: str) -> dict[str, Any]:
        taken.append(run_id)
        return {"project_ids": [], "group_ids": [], "organization_ids": [], "cause": "x"}

    async def broken(*_: Any) -> Any:
        raise RuntimeError("worker lost the database")

    monkeypatch.setattr(gate_verdict_repost, "take_pending", take)
    monkeypatch.setattr(gate_verdict_repost, "finish_pending", finished.append)
    monkeypatch.setattr(gate_verdict_repost, "_reevaluate", broken)
    task = gate_verdict_repost.gate_verdict_reevaluate_task
    task.push_request(id="task-7")
    try:
        with pytest.raises(RuntimeError):
            task.run(pending=True)
    finally:
        task.pop_request()
    assert (taken, finished) == (["task-7"], [])


@pytest.mark.parametrize(
    ("requested", "scanned", "tip", "superseded", "live"),
    [
        (None, None, None, False, True),  # unpinned
        ("a" * 40, "a" * 40, "a" * 40, False, True),  # the tip's scan
        ("a" * 40, "a" * 40, "b" * 40, False, False),  # an older commit
        ("a" * 40, None, None, False, False),  # neither commit known
        ("a" * 40, None, "a" * 40, False, False),
        (None, None, None, True, False),  # superseded
    ],
)
def test_a_live_result_needs_the_scanned_commit_to_be_the_tip(
    requested: str | None, scanned: str | None, tip: str | None, superseded: bool, live: bool
) -> None:
    """Verification 3: as in SQL, two missing commits are not equal."""
    from datetime import UTC, datetime

    from models import Scan
    from tasks.vulnerability_rematch import _live_result

    scan = Scan(
        requested_sha=requested,
        scanned_sha=scanned,
        ref_tip_sha=tip,
        superseded_at=datetime.now(tz=UTC) if superseded else None,
    )
    assert _live_result(scan) is live
