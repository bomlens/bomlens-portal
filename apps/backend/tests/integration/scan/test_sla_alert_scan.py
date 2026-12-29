# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which scan the deadline alerts describe, on real Postgres.

Five projects are scanned through the real ingest and judgment with recorded
Trivy output, then both daily tasks run a week later and the in-app rows a
member receives are counted. With the finding layer on (the default) the
finding sweep alerts; with it off ``vuln_sla_sweep`` does, from the project's
current scan, the one the pages and the build gate read.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from models import Notification, Project, SecurityFinding, TaskRun
from tasks import security_finding_sla as finding_sweep
from tasks import vuln_sla_sweep as sca_sweep
from tests._db_required import migrate_to_head
from tests.integration.scan.test_sca_one_sla_db import (  # noqa: F401
    CRITICAL_ID,
    HIGH_ID,
    NPM,
    World,
    _environment,
    load,
    one,
    only,
)

pytestmark = pytest.mark.integration

PULL = "refs/pull/7/head"
#: Scans oldest first, as (ref, advisories it reports).
Layout = list[tuple[str | None, tuple[str, ...]]]
MAIN_ONLY: Layout = [("main", (CRITICAL_ID,))]
FIXED_ON_A_PULL_REQUEST: Layout = [("main", (CRITICAL_ID,)), (PULL, ())]
NEW_ON_A_PULL_REQUEST: Layout = [("main", (CRITICAL_ID,)), (PULL, (CRITICAL_ID, HIGH_ID))]
NO_REF: Layout = [(None, (CRITICAL_ID,))]
NEVER_THE_DEFAULT_BRANCH: Layout = [("dev", (CRITICAL_ID,))]

_TASKS = (sca_sweep._TASK_NAME, finding_sweep.SWEEP_TASK_NAME)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _setting(sync_session: Session, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Seven days for both severities, notifications written in-line, and no
    recorded run before or after the test."""
    import tasks.notify as notify_module

    monkeypatch.setenv("VULN_SLA_DAYS_HIGH", "7")

    def _inline(*args: Any, **kwargs: Any) -> None:
        notify_module.send_notification_task.apply(args=args, kwargs=kwargs)

    monkeypatch.setattr(notify_module.send_notification_task, "delay", _inline)

    def _clear() -> None:
        sync_session.execute(delete(TaskRun).where(TaskRun.task_name.in_(_TASKS)))
        sync_session.commit()

    _clear()
    yield
    _clear()


def _project(session: Session, layout: Layout) -> World:
    world = World(session)
    for ref, advisories in layout:
        world.run("source", only(load(NPM), *advisories), ref=ref)
    return world


def _daily_tasks(monkeypatch: pytest.MonkeyPatch, now: datetime) -> None:
    """Both tasks through Celery at *now*, so each records its window."""

    class _Frozen(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return now if tz is None else now.astimezone(tz)

    with monkeypatch.context() as clock:
        clock.setattr(sca_sweep, "datetime", _Frozen)
        clock.setattr(finding_sweep, "datetime", _Frozen)
        for task in (sca_sweep.vuln_sla_sweep, finding_sweep.security_finding_sla_sweep_task):
            result = task.apply()
            assert result.successful()
            assert not str(result.result.get("skipped_reason") or "").startswith("unexpected")


def _received(session: Session, user_id: uuid.UUID) -> list[tuple[str | None, int]]:
    """``(message, findings it names)`` of each in-app row the person has."""
    session.expire_all()
    rows = session.scalars(
        select(Notification)
        .where(Notification.user_id == user_id)
        .order_by(Notification.created_at)
    )
    return [(row.message_key, (row.params or {})["count"]) for row in rows]


@pytest.mark.parametrize(
    ("layout", "finding_layer", "vulnerability_check"),
    [
        pytest.param(MAIN_ONLY, 1, 1, id="main-only"),
        pytest.param(FIXED_ON_A_PULL_REQUEST, 1, 1, id="fixed-on-a-pull-request"),
        pytest.param(NEW_ON_A_PULL_REQUEST, 1, 1, id="new-on-a-pull-request"),
        pytest.param(NO_REF, 1, 1, id="no-ref"),
        # No default branch scan gave it a deadline, so only the check that
        # counts from the first sighting alerts.
        pytest.param(NEVER_THE_DEFAULT_BRANCH, 0, 1, id="never-the-default-branch"),
    ],
)
@pytest.mark.parametrize("states", ["true", "false"], ids=["finding-layer", "without-it"])
def test_who_alerts_and_on_how_many_findings(
    sync_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    states: str,
    layout: Layout,
    finding_layer: int,
    vulnerability_check: int,
) -> None:
    world = _project(sync_session, layout)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", states)
    if states == "true":
        expected = [("security_finding_sla_breach", finding_layer)] if finding_layer else []
    else:
        expected = [("vuln_sla_breach", vulnerability_check)]

    # Every day of the fortnight in which the deadline passes.
    start = datetime.now(UTC)
    for day in range(1, 15):
        _daily_tasks(monkeypatch, start + timedelta(days=day))

    assert _received(sync_session, world.member.id) == expected


def test_another_current_scan_does_not_repeat_an_alert(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    world = _project(sync_session, NEVER_THE_DEFAULT_BRANCH)
    start = datetime.now(UTC)
    _daily_tasks(monkeypatch, start + timedelta(days=7, hours=1))
    assert _received(sync_session, world.member.id) == [("vuln_sla_breach", 1)]

    world.run("source", only(load(NPM), CRITICAL_ID), ref="main")
    _daily_tasks(monkeypatch, start + timedelta(days=8, hours=1))

    assert _received(sync_session, world.member.id) == [("vuln_sla_breach", 1)]


def test_a_finding_merged_after_its_deadline_is_only_listed(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the finding layer: the deadline passed while only another
    branch had the finding, so no later run covers it."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    world = _project(sync_session, [("main", ()), (PULL, (CRITICAL_ID,))])
    now = datetime.now(UTC)
    for day in (-3, -2, -1):
        _daily_tasks(monkeypatch, now + timedelta(days=day))
    sync_session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.project_id == world.project.id)
        .values(first_detected_at=now - timedelta(days=9))
    )
    sync_session.commit()
    before = asyncio.run(_overdue())

    world.run("source", only(load(NPM), CRITICAL_ID), ref="main")
    for day in range(1, 10):
        _daily_tasks(monkeypatch, now + timedelta(days=day))

    assert _received(sync_session, world.member.id) == []
    assert asyncio.run(_overdue()).get("critical", 0) - before.get("critical", 0) == 1


def test_switching_the_finding_layer_off_and_on_can_announce_twice(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _project(sync_session, MAIN_ONLY)
    start = datetime.now(UTC)
    _daily_tasks(monkeypatch, start + timedelta(days=1))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    for day in (6, 7, 8):
        _daily_tasks(monkeypatch, start + timedelta(days=day, hours=1))
    assert _received(sync_session, world.member.id) == [("vuln_sla_breach", 1)]

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _daily_tasks(monkeypatch, start + timedelta(days=9))

    assert _received(sync_session, world.member.id) == [
        ("vuln_sla_breach", 1),
        ("security_finding_sla_breach", 1),
    ]


def test_the_vulnerability_alert_switch_covers_only_its_own_task(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VULN_SLA_ALERTS_ENABLED", "false")
    world = _project(sync_session, MAIN_ONLY)
    start = datetime.now(UTC)
    for day in (7, 8, 9):
        _daily_tasks(monkeypatch, start + timedelta(days=day))
    assert _received(sync_session, world.member.id) == [("security_finding_sla_breach", 1)]


async def _overdue() -> dict[str, int]:
    from core.config import database_url
    from services.vulnerability_service import overdue_counts_by_severity

    engine = create_async_engine(database_url())
    try:
        async with async_sessionmaker(engine)() as session:
            return await overdue_counts_by_severity(session)
    finally:
        await engine.dispose()


def test_the_startup_count_reads_the_current_scan(sync_session: Session) -> None:
    """The finding is overdue on the default branch and gone from a newer pull
    request scan: it still counts, until the project is archived."""
    before = asyncio.run(_overdue())
    world = _project(sync_session, FIXED_ON_A_PULL_REQUEST)
    detected = datetime.now(UTC) - timedelta(days=20)
    world.set_finding(one(world.project.id).id, first_detected_at=detected, sla_started_at=detected)
    world.refresh("sca", datetime.now(UTC).date())

    after = asyncio.run(_overdue())
    assert after.get("critical", 0) - before.get("critical", 0) == 1

    sync_session.execute(
        update(Project).where(Project.id == world.project.id).values(archived_at=datetime.now(UTC))
    )
    sync_session.commit()
    assert asyncio.run(_overdue()) == before
