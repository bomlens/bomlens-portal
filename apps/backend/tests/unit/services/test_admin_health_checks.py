"""
The components that say something stopped without saying so
(``services.admin_health_checks``): beat, backup, audit export, migrations,
queues, workers and the engine queue.

The judgments are pure and walked here; the reads run against a real database
and Redis, with the broken state made for real (audit rows, a cursor, queued
messages, a Redis that is not there, another revision). Rows are flushed and
rolled back, not committed: ``audit_logs`` cannot be emptied afterwards. The one
exception is the row the real export task has to find.
"""

from __future__ import annotations

import ast
import asyncio
import json
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis as _redis
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.config import database_url, redis_url
from models import AuditLog
from models.audit_export import AuditExportCursor
from models.task_run import TaskRun
from schemas.admin_ops import AdminDiskItem, HealthComponent
from schemas.admin_tasks import BeatStatusOut
from services import admin_health_checks as checks
from services import (
    admin_health_service,
    admin_task_service,
    beat_signal,
    beat_state,
    bounded_reads,
)
from services.admin_task_service import current_beat_status
from tasks import backup
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team
from tests._stalling_proxy import StallingProxy, stalling_proxy

pytestmark = pytest.mark.integration

_QUEUES = ("trustedoss.scan", "trustedoss.default", "trustedoss.security_check")
_ENGINE_QUEUE = "trustedoss.engine"
_BEAT_KEYS = (beat_signal.REDIS_KEY, beat_state.STARTED_KEY, beat_state.PUBLISHED_KEY)
_REPO = Path(__file__).resolve().parents[5]
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
_DEAD_REDIS = "redis://127.0.0.1:1/0"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as opened:
        yield opened
        await opened.rollback()
    await engine.dispose()


@pytest.fixture
def broker() -> Iterator[Any]:
    """The test Redis, with the keys these probes read emptied around the test."""
    client = _redis.Redis.from_url(redis_url(), decode_responses=True)
    keys = (*_QUEUES, _ENGINE_QUEUE, *_BEAT_KEYS)
    client.delete(*keys)
    bound = set(client.keys("_kombu.binding.*"))
    yield client
    # A worker the test starts binds its queues and does not unbind them.
    client.delete(*keys, *(set(client.keys("_kombu.binding.*")) - bound))
    client.close()  # type: ignore[no-untyped-call]


# ---------------------------------------------------------------------------
# beat
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "published_ago", "status", "code"),
    [
        ("ok", 3, "ok", "beat.ok"),
        ("stale", 45, "down", "beat.stopped"),
        # Back up after a stop, its first entry not due yet.
        ("started", 45, "ok", "beat.starting"),
        ("started", None, "ok", "beat.starting"),
        # A new or flushed Redis: nothing to go on, which is not a stopped beat.
        ("unknown", None, "degraded", "beat.no_record"),
        # Up for longer than its shortest interval, and nothing was ever sent.
        ("stale", None, "down", "beat.never_published"),
    ],
)
def test_beat_wording(state: Any, published_ago: int | None, status: str, code: str) -> None:
    published = None if published_ago is None else NOW - timedelta(minutes=published_ago)
    component = checks.judge_beat(_beat(state, published_at=published), NOW)
    assert (component.status, component.detail_code) == (status, code)


def _beat(state: Any = "ok", **over: datetime | None) -> BeatStatusOut:
    facts: dict[str, Any] = {
        "last_published_at": over.get("published_at", NOW),
        "started_at": over.get("started_at", NOW - timedelta(days=1)),
    }
    return BeatStatusOut(state=state, stale_after_seconds=900, **facts)


@pytest.mark.parametrize(
    ("published_ago", "started_ago", "state", "code"),
    [
        (60, 120, "stale", "beat.stopped"),
        (0, 120, "ok", "beat.ok"),
        # Restarted just now; the publish on record is the previous beat's.
        (60, 2, "started", "beat.starting"),
    ],
)
def test_the_health_row_and_the_tasks_screen_judge_beat_alike(
    broker: Any, published_ago: int, started_ago: int, state: str, code: str
) -> None:
    now = datetime.now(UTC)
    broker.set(beat_signal.REDIS_KEY, (now - timedelta(minutes=published_ago)).isoformat())
    broker.set(beat_state.STARTED_KEY, (now - timedelta(minutes=started_ago)).isoformat())

    screen = current_beat_status(now)

    assert screen is not None and screen.state == state
    assert checks.judge_beat(admin_health_service._read_beat(), now).detail_code == code


async def test_with_redis_gone_nothing_that_needs_it_is_healthy_or_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REDIS_URL", _DEAD_REDIS)
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    rows = await _rows()
    assert rows["redis"].status == "down"
    for name, code in {
        "beat": "beat.unreadable",
        "queues": "queues.unreadable",
        "engine": "engine.unreadable",
        "celery": "probe.unreadable",
    }.items():
        assert (rows[name].status, rows[name].detail_code) == ("degraded", code)
        assert rows[name].value is None
    assert rows["postgres"].status == "ok"


async def _rows() -> dict[str, HealthComponent]:
    payload = await admin_health_service.get_system_health()
    return {str(row.name): row for row in payload.components}


# ---------------------------------------------------------------------------
# workers
# ---------------------------------------------------------------------------

_ALL = [{"name": queue} for queue in _QUEUES]


@pytest.mark.parametrize(
    ("replies", "waiting", "idle", "status", "code"),
    [
        ({"w1": _ALL}, 5, None, "ok", "celery.workers_responded"),
        ({"w1": _ALL[:1], "w2": _ALL[1:]}, 0, None, "ok", "celery.workers_responded"),
        # Another worker may consume it and be too busy to say so.
        ({"w1": _ALL[:2]}, 0, None, "degraded", "celery.queues_unconsumed"),
        # Silence alone: busy or stopped.
        ({}, 0, None, "degraded", "celery.no_reply"),
        ({}, None, None, "degraded", "celery.no_reply"),
        # Silence with evidence.
        ({}, 3, None, "down", "celery.stopped_waiting"),
        ({}, 0, 15, "down", "celery.stopped_idle"),
        ({}, None, 15, "down", "celery.stopped_idle"),
    ],
)
def test_worker_judgment(
    replies: dict[str, Any], waiting: int | None, idle: int | None, status: str, code: str
) -> None:
    component = checks.judge_workers(
        replies, needed=list(_QUEUES), waiting=waiting, idle_minutes=idle
    )
    assert (component.status, component.detail_code) == (status, code)
    if code == "celery.queues_unconsumed":
        assert component.detail_params == {"queues": _QUEUES[2]}
        assert "that answered" in (component.detail or "")


@pytest.mark.parametrize(
    ("beat", "expected"),
    [
        (None, False),
        (_beat(), True),
        (_beat("stale"), False),
        (_beat("started"), False),
        # Up for ten minutes: the workers may still be starting.
        (_beat(started_at=NOW - timedelta(minutes=10)), False),
        (_beat(started_at=None), False),
    ],
)
def test_when_a_run_must_have_started(beat: BeatStatusOut | None, expected: bool) -> None:
    assert checks.workers_should_have_run(beat, NOW) is expected


async def test_a_run_of_the_engine_worker_is_not_one_of_the_others(session: AsyncSession) -> None:
    await session.execute(text("DELETE FROM task_runs"))
    now = await session.scalar(select(func.now()))
    assert now is not None

    def add(task: str, minutes: int) -> None:
        session.add(
            TaskRun(
                task_name=task,
                celery_task_id=uuid.uuid4().hex,
                attempt=1,
                started_at=now - timedelta(minutes=minutes),
            )
        )

    add("trustedoss.bomlens_engine_reaper", 1)
    add("trustedoss.export_audit_log", 20)
    await session.flush()
    assert await checks.read_ran_recently(session, 900) is False
    add("trustedoss.export_audit_log", 10)
    await session.flush()
    assert await checks.read_ran_recently(session, 900) is True


@pytest.mark.parametrize(
    ("message", "publishing", "status", "code"),
    [
        (False, False, "degraded", "celery.no_reply"),
        (True, False, "down", "celery.stopped_waiting"),
        (False, True, "down", "celery.stopped_idle"),
    ],
)
async def test_the_row_of_workers_that_are_all_gone(
    broker: Any,
    monkeypatch: pytest.MonkeyPatch,
    message: bool,
    publishing: bool,
    status: str,
    code: str,
) -> None:
    """No worker runs on the test Redis, so the silence is real."""

    async def _none_ran(_session: AsyncSession, seconds: int) -> bool:
        assert seconds == 900
        return False

    monkeypatch.setattr(checks, "read_ran_recently", _none_ran)
    if message:
        broker.rpush("trustedoss.default", "a")
    if publishing:
        now = datetime.now(UTC)
        broker.set(beat_signal.REDIS_KEY, now.isoformat())
        broker.set(beat_state.STARTED_KEY, (now - timedelta(hours=1)).isoformat())
    row = (await _rows())["celery"]
    assert (row.status, row.detail_code) == (status, code)


def test_a_live_worker_names_its_queues(broker: Any) -> None:
    from celery import Celery
    from celery.contrib.testing.worker import start_worker

    app = Celery("t", broker=redis_url(), set_as_current=False)
    for queue in _QUEUES[:2]:
        app.amqp.queues.select_add(queue)
    with start_worker(
        app, pool="solo", perform_ping_check=False, queues=list(_QUEUES[:2]), loglevel="ERROR"
    ):
        replies = admin_health_service.ask_workers()
    assert [{q["name"] for q in queues} for queues in replies.values()] == [set(_QUEUES[:2])]


# ---------------------------------------------------------------------------
# backup
# ---------------------------------------------------------------------------


def _facts(**hours_ago: float | None) -> checks.BackupFacts:
    at = {
        name: None if hours is None else NOW - timedelta(hours=hours)
        for name, hours in hours_ago.items()
    }
    return checks.BackupFacts(
        now=NOW,
        installed_at=at.get("installed", NOW - timedelta(days=90)),
        completed_at=at.get("completed"),
        failed_at=at.get("failed"),
        restored_at=at.get("restored"),
    )


#: At 12:00 the 00:00 run is past its six-hour grace.
_DUE = datetime(2026, 12, 26, 0, 0, tzinfo=UTC)


def test_the_due_backup_is_the_latest_one_past_its_grace() -> None:
    assert checks.backup_due(NOW) == _DUE
    # 03:00 is inside the grace of the night's run, so the one before is due.
    assert checks.backup_due(_DUE + timedelta(hours=3)) == _DUE - timedelta(days=1)


@pytest.mark.parametrize(
    ("hours_ago", "status", "code"),
    [
        ({"completed": 11.9}, "ok", "backup.ok"),
        ({"completed": 36}, "degraded", "backup.overdue"),
        ({}, "degraded", "backup.none_recorded"),
        # A new installation: no 00:00 has passed since it was set up.
        ({"installed": 5}, "ok", "backup.not_due_yet"),
        ({"installed": 30}, "degraded", "backup.none_recorded"),
        # Restored this morning: the dump has no record of its own backup.
        ({"completed": 36, "restored": 2}, "ok", "backup.after_restore"),
        ({"restored": 2}, "ok", "backup.after_restore"),
        # Restored before the run that should have followed.
        ({"completed": 60, "restored": 40}, "degraded", "backup.overdue"),
        ({"completed": 11.9, "failed": 11}, "degraded", "backup.failed"),
        ({"failed": 11, "installed": 20}, "degraded", "backup.failed_none_completed"),
        # A retry that then succeeded.
        ({"completed": 11, "failed": 11.9}, "ok", "backup.ok"),
        # A failure the restored database carries from before.
        ({"failed": 30, "restored": 2}, "ok", "backup.after_restore"),
    ],
)
def test_backup_judgment(hours_ago: dict[str, float], status: str, code: str) -> None:
    component = checks.judge_backup(_facts(**hours_ago), _DUE)
    assert (component.status, component.detail_code) == (status, code)


def test_backup_without_a_schedule_is_unknown() -> None:
    component = checks.judge_backup(_facts(completed=1), None)
    assert (component.status, component.detail_code) == ("degraded", "backup.unreadable")


def _audit(action: str, kind: str | None, at: datetime) -> AuditLog:
    return AuditLog(
        target_table="backups",
        target_id=f"t-{uuid.uuid4().hex[:8]}",
        action=action,
        diff={"kind": kind} if kind else {},
        created_at=at,
    )


async def test_backup_facts_come_from_the_automatic_backup_rows(session: AsyncSession) -> None:
    later = datetime.now(UTC) + timedelta(days=1)  # after anything already there
    session.add_all(
        [
            _audit("backup.completed", "auto", later),
            _audit("backup.completed", "manual", later + timedelta(hours=1)),
            _audit("backup.failed", "auto", later + timedelta(hours=2)),
            _audit("backup.failed", "manual", later + timedelta(hours=3)),
            _audit("backup.restored", None, later + timedelta(hours=4)),
        ]
    )
    await session.flush()

    facts = await checks.read_backup_facts(session)

    assert facts.completed_at == later
    assert facts.failed_at == later + timedelta(hours=2)
    assert facts.restored_at == later + timedelta(hours=4)
    assert facts.installed_at is None or facts.installed_at < later


_BROKEN = backup.RestoreTaskError("broken")
_TOO_LONG = SoftTimeLimitExceeded()


@pytest.mark.parametrize(
    ("stage", "function", "error", "replaced"),
    [
        ("security_checks_check", "_check_security_check_archive", _BROKEN, False),
        # One transaction, rolled back by a failure.
        ("psql_restore", "_run_psql_restore", _BROKEN, False),
        ("psql_restore", "_run_psql_restore", _TOO_LONG, False),
        ("workspace_extract", "_extract_workspace_archive", _BROKEN, True),
        ("workspace_extract", "_extract_workspace_archive", _TOO_LONG, True),
        ("security_checks_extract", "_extract_security_check_archive", _BROKEN, True),
        ("security_checks_extract", "_extract_security_check_archive", _TOO_LONG, True),
    ],
)
async def test_a_failed_restore_counts_once_the_database_was_replaced(
    session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    function: str,
    error: Exception,
    replaced: bool,
) -> None:
    """The restore task fails or reaches its time limit in ``stage``; the row
    is the one it writes."""

    def fail(_archive: Path) -> None:
        raise error

    written: list[AuditLog] = []

    class _Writes:
        add = staticmethod(written.append)
        commit = staticmethod(lambda: None)
        execute = staticmethod(lambda _statement: None)

    monkeypatch.setattr(backup, "sync_session_scope", lambda: nullcontext(_Writes))
    monkeypatch.setenv("BACKUPS_ROOT", str(tmp_path))
    name = "manual-20260509T120000Z"
    (tmp_path / name).mkdir()
    for file in (
        "postgres.sql.gz",
        "workspace.tar.gz",
        backup.SECURITY_CHECK_ARCHIVE,
        "manifest.json",
    ):
        (tmp_path / name / file).write_text("{}", encoding="utf-8")
    for step in (
        "_check_security_check_archive",
        "_run_psql_restore",
        "_extract_workspace_archive",
        "_extract_security_check_archive",
    ):
        monkeypatch.setattr(backup, step, fail if step == function else lambda _archive: None)
    with pytest.raises(type(error)):
        backup.restore_backup_task.run(name=name, actor_user_id="")
    (row,) = written
    assert row.action == "backup.restore_failed"
    assert row.diff is not None and row.diff["stage"] == stage

    before = (await checks.read_backup_facts(session)).restored_at
    row.created_at = datetime.now(UTC) + timedelta(days=1)  # after anything already there
    session.add(row)
    await session.flush()
    restored = (await checks.read_backup_facts(session)).restored_at
    assert restored == (row.created_at if replaced else before)


# ---------------------------------------------------------------------------
# audit export
# ---------------------------------------------------------------------------

_WINDOW = timedelta(minutes=15)


def _export(**over: Any) -> checks.ExportFacts:
    facts: dict[str, Any] = {
        "now": NOW,
        "has_cursor": True,
        "last_run_at": NOW - timedelta(minutes=2),
        "advanced_at": NOW - timedelta(minutes=2),
        "pending": 0,
        "oldest_pending_at": None,
        "beat_started_at": NOW - timedelta(days=1),
    }
    return checks.ExportFacts(**(facts | over))


_HOUR_AGO = NOW - timedelta(hours=1)


@pytest.mark.parametrize(
    ("over", "status", "code"),
    [
        ({}, "ok", "audit_export.ok"),
        # Caught up for hours, then a few new rows: not stuck.
        (
            {"advanced_at": _HOUR_AGO, "pending": 3, "oldest_pending_at": NOW},
            "ok",
            "audit_export.ok",
        ),
        # A backfill: old rows wait, and the position is moving.
        ({"pending": 500, "oldest_pending_at": _HOUR_AGO}, "ok", "audit_export.ok"),
        (
            {"pending": checks.PENDING_COUNT_CAP + 1, "oldest_pending_at": _HOUR_AGO},
            "ok",
            "audit_export.behind_capped",
        ),
        (
            {"pending": 3, "oldest_pending_at": _HOUR_AGO, "advanced_at": _HOUR_AGO},
            "degraded",
            "audit_export.stuck",
        ),
        # Also what a collector that refuses every batch looks like.
        ({"last_run_at": _HOUR_AGO}, "degraded", "audit_export.not_delivering"),
        ({"has_cursor": False, "last_run_at": None}, "degraded", "audit_export.never_delivered"),
        ({"last_run_at": None}, "degraded", "audit_export.never_delivered"),
        (
            {"has_cursor": False, "last_run_at": None, "beat_started_at": NOW},
            "ok",
            "audit_export.waiting_first_run",
        ),
        (
            {"last_run_at": _HOUR_AGO, "beat_started_at": NOW},
            "ok",
            "audit_export.waiting_first_run",
        ),
    ],
)
def test_export_judgment(over: dict[str, Any], status: str, code: str) -> None:
    component = checks.judge_export(_export(**over), window=_WINDOW, lag=timedelta(seconds=60))
    assert (component.status, component.detail_code) == (status, code)
    if code == "audit_export.not_delivering":
        assert component.detail_params == {"count": 0, "minutes": 60}


async def test_a_collector_that_refuses_is_not_said_to_be_a_run_that_is_missing(
    broker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real task, refused by the collector, leaves the cursor as it was."""
    from core.db import sync_session_scope
    from tasks import audit_export

    destination = f"https://collector.invalid/{uuid.uuid4().hex}"
    monkeypatch.setenv("AUDIT_EXPORT_URL", destination)
    monkeypatch.setenv("AUDIT_EXPORT_LAG_SECONDS", "0")

    async def _refuse(_url: str, _body: dict[str, Any]) -> int:
        raise audit_export.AuditExportDeliveryError("audit export rejected: 503")

    monkeypatch.setattr(audit_export, "_post", _refuse)
    with sync_session_scope() as writer:
        writer.add(_audit("backup.completed", "manual", datetime.now(UTC) - timedelta(minutes=5)))
        writer.commit()
    with pytest.raises(audit_export.AuditExportDeliveryError):
        await asyncio.to_thread(audit_export._run, None)

    row = (await _rows())["audit_export"]
    assert (row.status, row.detail_code) == ("degraded", "audit_export.never_delivered")


def test_the_export_window_is_one_period_and_its_grace() -> None:
    assert checks.export_window() == timedelta(minutes=15)


async def test_export_facts_follow_the_configured_destinations_cursor(
    session: AsyncSession, broker: Any
) -> None:
    destination = f"https://user:s3cret@collector.invalid/{uuid.uuid4().hex}"
    start = datetime.now(UTC) + timedelta(days=2)
    rows = [_audit("backup.completed", "auto", start + timedelta(seconds=i)) for i in range(4)]
    session.add_all(rows)
    await session.flush()
    session.add(
        AuditExportCursor(
            destination=destination,
            last_created_at=rows[1].created_at,
            last_id=rows[1].id,
            last_run_at=start,
        )
    )
    await session.flush()

    facts = await checks.read_export_facts(
        session, destination=destination, beat_started_at=None
    )

    assert (facts.has_cursor, facts.pending) == (True, 2)
    assert facts.oldest_pending_at == rows[2].created_at
    elsewhere = await checks.read_export_facts(
        session, destination=destination + "/new", beat_started_at=None
    )
    assert (elsewhere.has_cursor, elsewhere.pending) == (False, 0)


async def test_an_export_that_has_caught_up_has_nothing_pending(
    session: AsyncSession, broker: Any
) -> None:
    """The export writes no audit row of its own, so the backlog can reach zero."""
    destination = f"https://collector.invalid/{uuid.uuid4().hex}"
    last = (
        await session.execute(
            select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(1)
        )
    ).scalar_one_or_none()
    if last is None:
        last = _audit("backup.completed", "auto", datetime.now(UTC))
        session.add(last)
        await session.flush()
    session.add(
        AuditExportCursor(
            destination=destination,
            last_created_at=last.created_at,
            last_id=last.id,
            last_run_at=await session.scalar(select(func.now())),
        )
    )
    await session.flush()

    facts = await checks.read_export_facts(
        session, destination=destination, beat_started_at=None
    )

    assert (facts.pending, facts.oldest_pending_at) == (0, None)


async def test_the_export_address_is_nowhere_in_the_response(
    session: AsyncSession, broker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIT_EXPORT_URL", "https://user:s3cret@collector.invalid/hook")

    async def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("https://user:s3cret@collector.invalid/hook refused")

    for failing in (False, True):
        if failing:
            monkeypatch.setattr(checks, "read_export_facts", _boom)
        payload = await admin_health_service.get_system_health()
        (row,) = [c for c in payload.components if c.name == "audit_export"]
        said = payload.model_dump_json()
        assert "s3cret" not in said and "collector.invalid" not in said
    assert (row.status, row.detail_code, row.value) == ("degraded", "probe.unreadable", None)


async def test_without_a_destination_there_is_no_export_row(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AUDIT_EXPORT_URL", raising=False)
    payload = await admin_health_service.get_system_health()
    assert "audit_export" not in [c.name for c in payload.components]


# ---------------------------------------------------------------------------
# migrations
# ---------------------------------------------------------------------------


async def test_migrations_at_head(session: AsyncSession) -> None:
    component = await checks.probe_migrations(session)
    assert (component.status, component.detail_code) == ("ok", "migrations.at_head")


async def test_migrations_at_another_revision_are_down(session: AsyncSession) -> None:
    from core.readiness import _script_directory

    older = _script_directory().get_base()
    # The second is what an image rolled back over a newer database finds.
    for revision, code in ((older, "migrations.behind"), ("9999_newer", "migrations.ahead")):
        await session.execute(
            text("UPDATE alembic_version SET version_num = :revision"), {"revision": revision}
        )
        component = await checks.probe_migrations(session)
        assert (component.status, component.detail_code) == ("down", code)
        assert component.detail_params is not None
        assert component.detail_params["current"] == revision
        assert ("upgrade head" in (component.detail or "")) is (code == "migrations.behind")


async def test_migrations_that_cannot_be_read_are_unknown() -> None:
    class _Broken:
        async def execute(self, _statement: Any) -> Any:
            raise RuntimeError("no table")

    broken: Any = _Broken()
    component = await checks.probe_migrations(broken)
    assert (component.status, component.detail_code) == ("degraded", "migrations.unknown")


# ---------------------------------------------------------------------------
# queues and the engine queue
# ---------------------------------------------------------------------------


def test_queues_report_what_waits(broker: Any) -> None:
    broker.rpush("trustedoss.scan", "a", "b")
    broker.rpush("trustedoss.security_check", "c")
    component = checks.judge_queues(admin_health_service._read_queues())
    assert (component.status, component.detail_code) == ("ok", "queues.waiting")
    assert component.detail_params == {"scan": 2, "default": 0, "security_check": 1}
    assert component.value == 3


@pytest.mark.parametrize("queue", _QUEUES)
def test_a_queue_at_its_alert_threshold_is_backlogged(
    queue: str, broker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("SCAN_QUEUE", "DEFAULT_QUEUE", "SECURITY_CHECK_QUEUE"):
        monkeypatch.setenv(f"QUEUE_BACKLOG_ALERT_{name}_THRESHOLD", "2")
    broker.rpush(queue, "a", "b")
    component = checks.judge_queues(admin_health_service._read_queues())
    assert (component.status, component.detail_code) == ("degraded", "queues.backlog")


_LIMIT = 3900


@pytest.mark.parametrize(
    ("waiting", "queued", "oldest", "started", "status", "code"),
    [
        (0, 0, 0, False, "ok", "engine.waiting"),
        (2, 2, 600, False, "ok", "engine.waiting"),
        (10, 10, 60, True, "degraded", "engine.backlog"),
        (1, 1, _LIMIT + 1, False, "degraded", "engine.not_picked_up"),
        # Eight waiting behind two slots of twenty-minute scans: the last one
        # waits longer than any scan may run, and nothing is wrong.
        (8, 8, _LIMIT + 1, True, "ok", "engine.waiting"),
        # Beat's clean-up messages pile up behind them, every five minutes.
        (19, 8, _LIMIT + 1, True, "ok", "engine.waiting"),
        (16, 0, 0, True, "ok", "engine.waiting"),
        # No scan to wait for, but the clean-ups say nobody reads the queue.
        (16, 0, 0, False, "degraded", "engine.not_reading"),
        (15, 0, 0, False, "ok", "engine.waiting"),
        (17, 1, 600, False, "degraded", "engine.not_reading"),
        # A batch just submitted to an idle engine.
        (9, 9, 5, False, "ok", "engine.waiting"),
        (30, 30, 5, False, "degraded", "engine.backlog"),
        # A queued row with no message is the reaper's business, not this row's.
        (0, 1, 9000, False, "ok", "engine.waiting"),
    ],
)
def test_engine_judgment(
    waiting: int,
    queued: int,
    oldest: int,
    started: bool,
    status: str,
    code: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks.celery_app import _build_beat_schedule

    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    monkeypatch.setattr(checks, "beat_schedule", _build_beat_schedule)
    facts = checks.EngineFacts(queued=queued, oldest_seconds=oldest, started_recently=started)
    component = checks.judge_engine(waiting, facts)
    assert (component.status, component.detail_code) == (status, code)
    assert component.value == min(waiting, queued)


@pytest.mark.parametrize(
    ("kind", "status", "minutes", "oldest", "started"),
    [
        ("source", "queued", 90, 90 * 60, False),
        ("source", "succeeded", 30, 0, True),
        ("source", "running", 90, 0, False),
        # An upload runs on the scan worker, whatever engine scans use.
        ("sbom", "queued", 90, 0, False),
        ("sbom", "succeeded", 30, 0, False),
        # So does a container scan here: only source scans use the engine.
        ("container", "queued", 90, 0, False),
        ("container", "succeeded", 30, 0, False),
    ],
)
async def test_engine_facts_are_of_the_kinds_the_engine_scans(
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    status: str,
    minutes: int,
    oldest: int,
    started: bool,
) -> None:
    """``minutes`` ago is when a queued scan was made, and when others started."""
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    monkeypatch.setenv("SCAN_CONTAINER_ENGINE", "inprocess")
    monkeypatch.setattr(session, "commit", session.flush)
    org = await make_organization(session)
    project = await make_project(session, team=await make_team(session, organization=org))
    scan = await make_scan(session, project=project, status=status)
    await session.execute(
        text("UPDATE scans SET started_at = NULL, status = 'cancelled' WHERE id <> :id"),
        {"id": scan.id},
    )
    await session.execute(
        text(
            "UPDATE scans SET kind = :kind, created_at = now() - make_interval(mins => :minutes),"
            " started_at = CASE WHEN status = 'queued' THEN NULL"
            " ELSE now() - make_interval(mins => :minutes) END WHERE id = :id"
        ),
        {"kind": kind, "minutes": minutes, "id": scan.id},
    )
    facts = await checks.read_engine_facts(session)
    assert (facts.oldest_seconds, facts.started_recently) == (oldest, started)
    assert facts.queued == (1 if oldest else 0)


@pytest.mark.parametrize(
    ("source", "container", "shown"),
    [
        ("inprocess", "inprocess", False),
        ("bomlens", "inprocess", True),
        ("inprocess", "bomlens", True),
    ],
)
async def test_the_engine_row_only_where_an_engine_is_used(
    session: AsyncSession,
    broker: Any,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    container: str,
    shown: bool,
) -> None:
    monkeypatch.setenv("SCAN_ENGINE", source)
    monkeypatch.setenv("SCAN_CONTAINER_ENGINE", container)
    payload = await admin_health_service.get_system_health()
    rows = {c.name: c for c in payload.components}
    assert ("engine" in rows) is shown
    if shown:
        # Idle, and its worker never answers a ping: not a fault.
        assert rows["engine"].status == "ok"


# ---------------------------------------------------------------------------
# One probe does not take the others down
# ---------------------------------------------------------------------------


async def test_a_probe_that_breaks_the_transaction_leaves_the_next_ones_working(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _breaks(opened: AsyncSession) -> Any:
        await opened.execute(text("SELECT no_such_column"))

    monkeypatch.setattr(admin_health_service, "_probe_active_scans", _breaks)
    payload = await admin_health_service.get_system_health()
    rows = {str(c.name): c for c in payload.components}

    assert rows["active_scans"].detail_code == "probe.unreadable"
    assert rows["last_24h_errors"].detail_code == "last_24h_errors.count"
    assert rows["migrations"].detail_code == "migrations.at_head"
    assert "no_such_column" not in payload.model_dump_json()


async def test_a_slow_read_costs_its_own_row_only(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _slow(opened: AsyncSession) -> Any:
        await opened.execute(text("SELECT pg_sleep(30)"))

    monkeypatch.setattr(admin_health_service, "DATABASE_READ_SECONDS", 0.5)
    monkeypatch.setattr(admin_health_service, "_probe_active_scans", _slow)
    rows = await _rows()
    assert (rows["active_scans"].detail_code, rows["active_scans"].value) == (
        "probe.unreadable",
        None,
    )
    assert rows["postgres"].status == "ok"
    assert rows["backup"].detail_code != "probe.unreadable"


_DATABASE_ROWS = (
    "active_scans",
    "last_24h_errors",
    "vulnerability_rematch",
    "backup",
)


def _left_behind() -> dict[str, int]:
    return {
        "threads": len([t for t in threading.enumerate() if t.name.startswith("bounded-read-")]),
        "tasks": len(asyncio.all_tasks()) - 1,
        "closing": len(bounded_reads._leaving),
    }


async def _nothing_left(proxy: StallingProxy, seconds: float = 6) -> None:
    end = time.monotonic() + seconds
    while (any(_left_behind().values()) or proxy.open_connections) and time.monotonic() < end:
        await asyncio.sleep(0.02)
    assert _left_behind() == {"threads": 0, "tasks": 0, "closing": 0}
    assert proxy.open_connections == 0


@pytest.fixture
def silent_database(monkeypatch: pytest.MonkeyPatch) -> Iterator[StallingProxy]:
    monkeypatch.delenv("DATABASE_URL_APP", raising=False)
    url = make_url(database_url())
    with stalling_proxy(url.host or "localhost", url.port or 5432) as proxy:
        through = url.set(host="127.0.0.1", port=proxy.port)
        monkeypatch.setenv("DATABASE_URL", through.render_as_string(hide_password=False))
        yield proxy


@pytest.fixture
def silent_redis(monkeypatch: pytest.MonkeyPatch) -> Iterator[StallingProxy]:
    url = make_url(redis_url())
    with stalling_proxy(url.host or "localhost", url.port or 6379) as proxy:
        monkeypatch.setenv(
            "REDIS_URL", url.set(host="127.0.0.1", port=proxy.port).render_as_string(False)
        )
        yield proxy


async def test_a_database_that_goes_silent_after_the_first_query(
    silent_database: StallingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The case ``wait_for`` around an asyncpg query does not end: it waits for
    the cancelled query, which waits for a second connection to the server."""
    proxy = silent_database
    monkeypatch.setattr(admin_health_service, "DATABASE_READ_SECONDS", 0.5)
    monkeypatch.setattr(admin_health_service, "DATABASE_TOTAL_SECONDS", 2.0)
    count = admin_health_service._probe_active_scans

    async def _silent_now(opened: AsyncSession) -> HealthComponent:
        proxy.stalled = True
        return await count(opened)

    monkeypatch.setattr(admin_health_service, "_probe_active_scans", _silent_now)
    for _ in range(3):
        proxy.stalled = False
        started = time.monotonic()
        rows = await _rows()
        assert time.monotonic() - started < 8
        assert rows["postgres"].status == "ok"
        for name in _DATABASE_ROWS:
            assert rows[name].detail_code == "probe.unreadable", name
            assert rows[name].value is None
        assert rows["queues"].detail_code == "queues.waiting"
        await _nothing_left(proxy)


async def test_a_silent_database_is_down_and_back_on_the_next_call(
    silent_database: StallingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_health_service, "DATABASE_READ_SECONDS", 0.5)
    silent_database.stalled = True
    rows = await _rows()
    assert rows["postgres"].status == "down"
    assert {rows[name].detail_code for name in _DATABASE_ROWS} == {"probe.unreadable"}
    assert rows["disk"].detail_code != "probe.unreadable"
    silent_database.stalled = False
    monkeypatch.setattr(admin_health_service, "DATABASE_READ_SECONDS", 5.0)
    rows = await _rows()
    assert rows["postgres"].status == "ok"
    assert rows["active_scans"].detail_code == "active_scans.count"
    await _nothing_left(silent_database)


async def test_no_free_connection_is_not_a_database_that_is_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _busy(*_args: Any) -> None:
        raise bounded_reads.NoFreeConnection("busy")

    monkeypatch.setattr(bounded_reads.DatabaseReads, "read", _busy)
    row = (await _rows())["postgres"]
    assert (row.status, row.detail_code) == ("degraded", "probe.unreadable")


async def test_a_silent_redis_leaves_the_database_rows_and_no_thread(
    silent_redis: StallingProxy,
) -> None:
    """Asked fifteen times at once, four times over, as many admins would."""
    silent_redis.stalled = True
    most = 0
    for _ in range(4):
        started = time.monotonic()
        asked = [asyncio.create_task(_rows()) for _ in range(15)]
        while not all(task.done() for task in asked):
            most = max(most, _left_behind()["threads"])
            await asyncio.sleep(0.01)
        rows = asked[0].result()
        assert time.monotonic() - started < 6
        assert rows["redis"].status == "down"
        assert rows["postgres"].status == "ok"
        assert rows["active_scans"].detail_code == "active_scans.count"
        assert rows["migrations"].detail_code == "migrations.at_head"
        assert rows["disk"].detail_code != "probe.unreadable"
    assert most <= 7
    await _nothing_left(silent_redis)


async def test_the_task_list_asks_a_silent_redis_without_leaving_threads(
    silent_redis: StallingProxy,
) -> None:
    """The schedule screen asks the workers too, for a run that is late."""
    silent_redis.stalled = True
    started = time.monotonic()
    answered = await asyncio.wait_for(
        asyncio.to_thread(admin_task_service._consumed_queues), timeout=10
    )
    assert answered == (None, set())
    assert time.monotonic() - started < admin_task_service._ASK_WORKERS_SECONDS
    assert silent_redis.wait_until_empty()


async def test_a_redis_that_goes_silent_after_the_ping(
    silent_redis: StallingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    ping = admin_health_service._probe_redis

    def _then_silent() -> HealthComponent:
        answered = ping()
        silent_redis.stalled = True
        return answered

    monkeypatch.setattr(admin_health_service, "_probe_redis", _then_silent)
    for _ in range(3):
        silent_redis.stalled = False
        rows = await _rows()
        assert rows["redis"].status == "ok"
        assert rows["celery"].detail_code == "probe.unreadable"
        assert rows["beat"].detail_code == "beat.unreadable"
        assert rows["queues"].detail_code == "queues.unreadable"
        assert rows["active_scans"].detail_code == "active_scans.count"
        await _nothing_left(silent_redis)


async def test_a_blocking_probe_that_never_ends_costs_its_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(admin_health_service, "PROBE_BUDGET_SECONDS", 0.3)
    release = threading.Event()

    def _hangs() -> Any:
        release.wait(30)

    monkeypatch.setattr(admin_health_service, "ask_workers", _hangs)
    try:
        started = time.monotonic()
        rows = await _rows()
        assert time.monotonic() - started < 5
    finally:
        release.set()
    assert rows["celery"].detail_params == {"error": "TimeoutError"}
    assert rows["active_scans"].detail_code == "active_scans.count"


async def test_a_caller_that_leaves_does_not_end_the_run_the_others_wait_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runs = 0
    collect = admin_health_service._collect

    async def _counted() -> Any:
        nonlocal runs
        runs += 1
        return await collect()

    monkeypatch.setattr(admin_health_service, "_collect", _counted)
    first = asyncio.create_task(_rows())
    await asyncio.sleep(0.05)
    second = asyncio.create_task(_rows())
    await asyncio.sleep(0.05)
    first.cancel()
    assert (await second)["postgres"].status == "ok"
    assert runs == 1
    await _rows()
    assert runs == 2


def _volume(name: Any, status: Any = "ok", **over: Any) -> AdminDiskItem:
    facts: dict[str, Any] = {
        "path": None,
        "total_bytes": 100,
        "used_bytes": 50,
        "free_bytes": 50,
        "used_pct": 50.0,
        "threshold_warning": 80.0,
        "threshold_critical": 90.0,
    }
    return AdminDiskItem(name=name, status=status, **(facts | over))


@pytest.mark.parametrize(
    ("volumes", "status", "code"),
    [
        ([_volume("workspace"), _volume("redis")], "ok", None),
        ([_volume("workspace"), _volume("root_fs", "down", used_pct=95.0)], "down", "worst_mount"),
        (
            [_volume("workspace", "down", used_pct=None, error="did not answer in time")],
            "down",
            "worst_mount_unknown",
        ),
        ([_volume("redis", "degraded", used_pct=85.0)], "degraded", "worst_mount"),
        # The redis row says this one.
        ([_volume("redis", "down", used_pct=None, error="TimeoutError")], "ok", None),
    ],
)
def test_the_disk_row_is_about_volumes(
    volumes: list[AdminDiskItem], status: str, code: str | None
) -> None:
    row = admin_health_service._probe_disk(volumes)
    assert (row.status, row.detail_code) == (status, code and f"disk.{code}")


# ---------------------------------------------------------------------------
# The codes the screen has words for
# ---------------------------------------------------------------------------


def test_the_contract_lists_every_code_the_service_sends() -> None:
    contract = json.loads((_REPO / "tests/contracts/health-detail-codes.json").read_text())
    components = set(checks.ComponentName.__args__) | {"probe"}  # type: ignore[attr-defined]
    written: set[str] = set()
    for module in (checks, admin_health_service):
        for node in ast.walk(ast.parse(Path(module.__file__).read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                group, dot, state = node.value.partition(".")
                if dot and group in components and state.replace("_", "").isalpha():
                    written.add(node.value)
    # Audit actions the backup probe filters on, not detail codes.
    written -= {"backup.completed", "backup.restored", "backup.restore_failed"}
    # Written as f"{name}.unreadable".
    written |= {f"{name}.unreadable" for name in checks._OWN_UNREADABLE}
    # The rematch row builds its code from the parts it says.
    parts = ("overdue", "failing", "no_sbom")
    for mask in range(8):
        said = [part for i, part in enumerate(parts) if mask & (1 << i)]
        if not {"overdue", "failing"} & set(said):
            said.insert(0, "up_to_date")
        written.add("vulnerability_rematch." + "_and_".join(said))

    assert written == set(contract["codes"])
