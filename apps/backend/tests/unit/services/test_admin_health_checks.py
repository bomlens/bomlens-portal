"""
The components that say something stopped without saying so
(``services.admin_health_checks``): beat, backup, audit export, migrations,
queues and the engine queue.

The judgments are pure and walked here; the reads run against a real database
and Redis, with the broken state made for real (audit rows, a cursor, queued
messages, a Redis that is not there, another revision). Rows are flushed and
rolled back, never committed: ``audit_logs`` cannot be emptied afterwards.
"""

from __future__ import annotations

import ast
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis as _redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.config import redis_url
from models import AuditLog
from models.audit_export import AuditExportCursor
from services import admin_health_checks as checks
from services import admin_health_service, beat_signal, beat_state
from services.admin_task_service import current_beat_status
from tests._db_required import migrate_to_head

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
    from core.config import database_url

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
    yield client
    client.delete(*keys)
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
    ],
)
def test_beat_wording(state: str, published_ago: int | None, status: str, code: str) -> None:
    published = None if published_ago is None else NOW - timedelta(minutes=published_ago)
    component = checks.judge_beat(state=state, published_at=published, now=NOW)
    assert (component.status, component.detail_code) == (status, code)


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
    assert checks.probe_beat().detail_code == code


def test_beat_with_redis_gone_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIS_URL", _DEAD_REDIS)
    component = checks.probe_beat()
    assert (component.status, component.detail_code, component.value) == (
        "degraded",
        "beat.unreadable",
        None,
    )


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
        ({"failed": 11, "installed": 20}, "degraded", "backup.failed"),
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
        ({"last_run_at": _HOUR_AGO}, "degraded", "audit_export.stale_run"),
        ({"has_cursor": False, "last_run_at": None}, "degraded", "audit_export.never_ran"),
        ({"last_run_at": None}, "degraded", "audit_export.never_ran"),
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

    facts = await checks.read_export_facts(session, destination=destination)

    assert (facts.has_cursor, facts.pending) == (True, 2)
    assert facts.oldest_pending_at == rows[2].created_at
    elsewhere = await checks.read_export_facts(session, destination=destination + "/new")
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

    facts = await checks.read_export_facts(session, destination=destination)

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
        payload = await admin_health_service.get_system_health(session)
        (row,) = [c for c in payload.components if c.name == "audit_export"]
        said = payload.model_dump_json()
        assert "s3cret" not in said and "collector.invalid" not in said
    assert (row.status, row.detail_code, row.value) == ("degraded", "probe.unreadable", None)


async def test_without_a_destination_there_is_no_export_row(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AUDIT_EXPORT_URL", raising=False)
    payload = await admin_health_service.get_system_health(session)
    assert "audit_export" not in [c.name for c in payload.components]


# ---------------------------------------------------------------------------
# migrations
# ---------------------------------------------------------------------------


async def test_migrations_at_head(session: AsyncSession) -> None:
    component = await checks.probe_migrations(session)
    assert (component.status, component.detail_code) == ("ok", "migrations.at_head")


async def test_migrations_at_another_revision_are_down(session: AsyncSession) -> None:
    await session.execute(text("UPDATE alembic_version SET version_num = '0001_old'"))
    component = await checks.probe_migrations(session)
    assert (component.status, component.detail_code) == ("down", "migrations.behind")
    assert component.detail_params is not None
    assert component.detail_params["current"] == "0001_old"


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
    component = checks.probe_queues()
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
    component = checks.probe_queues()
    assert (component.status, component.detail_code) == ("degraded", "queues.backlog")


def test_queues_that_cannot_be_read_are_not_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIS_URL", _DEAD_REDIS)
    component = checks.probe_queues()
    assert (component.status, component.detail_code) == ("degraded", "queues.unreadable")
    assert component.value is None and component.detail_params is None


@pytest.mark.parametrize(
    ("waiting", "oldest", "status", "code"),
    [
        (0, 0, "ok", "engine.waiting"),
        (2, 600, "ok", "engine.waiting"),
        (10, 60, "degraded", "engine.backlog"),
        (1, 3901, "degraded", "engine.not_picked_up"),
        # A queued row with no message is the reaper's business, not this row's.
        (0, 9000, "ok", "engine.waiting"),
    ],
)
def test_engine_judgment(waiting: int, oldest: int, status: str, code: str) -> None:
    component = checks.judge_engine(waiting=waiting, oldest_seconds=oldest)
    assert (component.status, component.detail_code) == (status, code)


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
    payload = await admin_health_service.get_system_health(session)
    rows = {c.name: c for c in payload.components}
    assert ("engine" in rows) is shown
    if shown:
        # Idle, and its worker never answers a ping: not a fault.
        assert rows["engine"].status == "ok"


async def test_an_engine_queue_that_cannot_be_read_is_unknown(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REDIS_URL", _DEAD_REDIS)
    component = await checks.probe_engine(session)
    assert (component.status, component.detail_code, component.value) == (
        "degraded",
        "engine.unreadable",
        None,
    )


# ---------------------------------------------------------------------------
# One probe does not take the others down
# ---------------------------------------------------------------------------


async def test_a_probe_that_breaks_the_transaction_leaves_the_next_ones_working(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _breaks(opened: AsyncSession) -> Any:
        await opened.execute(text("SELECT no_such_column"))

    monkeypatch.setattr(admin_health_service, "_probe_disk", _breaks)
    payload = await admin_health_service.get_system_health(session)
    rows = {c.name: c for c in payload.components}

    assert rows["disk"].detail_code == "probe.unreadable"
    assert rows["active_scans"].detail_code == "active_scans.count"
    assert rows["migrations"].detail_code == "migrations.at_head"
    assert "no_such_column" not in payload.model_dump_json()


async def test_a_database_that_stops_answering_costs_one_budget(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    monkeypatch.setattr(admin_health_service, "PROBE_BUDGET_SECONDS", 1.0)
    asked: list[str] = []

    async def _hangs(opened: AsyncSession) -> Any:
        asked.append("disk")
        await opened.execute(text("SELECT pg_sleep(30)"))

    async def _never(opened: AsyncSession) -> Any:
        asked.append("later")

    monkeypatch.setattr(admin_health_service, "_probe_disk", _hangs)
    monkeypatch.setattr(admin_health_service, "_probe_active_scans", _never)
    started = time.monotonic()
    payload = await admin_health_service.get_system_health(session)
    rows = {str(c.name): c for c in payload.components}

    assert time.monotonic() - started < 15
    assert asked == ["disk"]
    for name in ("disk", "active_scans", "backup", "migrations"):
        assert rows[name].detail_code == "probe.unreadable", name
    assert rows["queues"].detail_code != "probe.unreadable"


def test_redis_that_accepts_and_never_answers_does_not_hang_the_ping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    import time

    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen()
    try:
        monkeypatch.setenv("REDIS_URL", f"redis://127.0.0.1:{silent.getsockname()[1]}/0")
        started = time.monotonic()
        component = admin_health_service._probe_redis()
    finally:
        silent.close()
    assert component.status == "down"
    assert time.monotonic() - started < 4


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
    written -= {"backup.completed", "backup.restored"}
    # The rematch row builds its code from the parts it says.
    parts = ("overdue", "failing", "no_sbom")
    for mask in range(8):
        said = [part for i, part in enumerate(parts) if mask & (1 << i)]
        if not {"overdue", "failing"} & set(said):
            said.insert(0, "up_to_date")
        written.add("vulnerability_rematch." + "_and_".join(said))

    assert written == set(contract["codes"])
