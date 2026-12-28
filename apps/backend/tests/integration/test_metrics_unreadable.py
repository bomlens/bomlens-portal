# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``/metrics`` with a store that is down, hung or not configured.

A value that cannot be read must have no sample: a zero there reads as "nothing
is wrong". The stores are broken with a closed port and with a proxy of this
test's own that stops forwarding, never by stopping a shared server.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import re
import socket
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pytest
import redis
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.config import database_url, redis_url, scan_hard_time_limit_seconds
from models import AuditLog, Scan
from models.audit_export import AuditExportCursor
from schemas.admin_ops import SystemHealthOut
from services import bounded_reads, build_worker_status, metrics_service, metrics_sources
from services.admin_health_service import get_system_health
from services.beat_signal import REDIS_KEY as BEAT_KEY
from services.beat_state import STARTED_KEY
from services.gate_verdict_triggers import REPOST_LAST_RUN_KEY
from services.rematch_queue import REASON_NO_STORED_SBOM
from services.sca_verdict_consistency import REDIS_KEY as CONSISTENCY_KEY
from services.sca_verdict_cutover_budget import REDIS_KEY as STREAKS_KEY
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_EXPORT_URL", raising=False)
    monkeypatch.delenv("GATE_VERDICTS_ENABLED", raising=False)
    monkeypatch.delenv("QUEUE_BACKLOG_METRICS_ENABLED", raising=False)


@contextlib.asynccontextmanager
async def _session() -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(database_url(), future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with factory() as session:
            yield session
    finally:
        await engine.dispose()


async def _render() -> str:
    return await metrics_service.render_metrics()


def _samples(body: str, name: str) -> dict[str, float]:
    """``{label block (or ""): value}`` of one series."""
    return {
        m.group(1) or "": float(m.group(2))
        for m in re.finditer(rf"^{name}(?:\{{([^}}]*)\}})? (\S+)$", body, re.MULTILINE)
    }


def _source_up(body: str) -> dict[str, float]:
    return {
        labels.split('"')[1]: value
        for labels, value in _samples(body, "bomlens_portal_metrics_source_up").items()
    }


DATABASE_SERIES = (
    "bomlens_portal_projects_total",
    "bomlens_portal_scans_total",
    "bomlens_portal_vulnerability_findings_open",
    "bomlens_portal_users_active",
    "bomlens_portal_task_runs_last_recorded_timestamp_seconds",
    "bomlens_portal_scans_finished_24h",
    "bomlens_portal_rematch_scans",
    "bomlens_portal_installed_timestamp_seconds",
    "bomlens_portal_schema_at_head",
    "bomlens_portal_rematch_uploads_without_original",
)


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _at(url: str, port: int) -> str:
    parts = urlsplit(url)
    credentials = parts.netloc.rsplit("@", 1)[0] + "@" if "@" in parts.netloc else ""
    return urlunsplit(parts._replace(netloc=f"{credentials}127.0.0.1:{port}"))


class _Proxy:
    """Forwards to the database. A connection in ``frozen`` swallows bytes."""

    def __init__(self) -> None:
        target = urlsplit(database_url())
        self.target = (target.hostname or "localhost", target.port or 5432)
        self.frozen: set[int] = set()
        self.hang = False
        self.opened = 0
        self.port = 0
        self._writers: list[asyncio.StreamWriter] = []

    async def __aenter__(self) -> _Proxy:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_: object) -> None:
        self.server.close()
        self.drop()

    def drop(self) -> None:
        for writer in self._writers:
            writer.transport.abort()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        number = self.opened
        self.opened += 1
        up_reader, up_writer = await asyncio.open_connection(*self.target)
        self._writers += [writer, up_writer]

        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            with contextlib.suppress(Exception):
                while data := await src.read(65536):
                    if not self.hang and number not in self.frozen:
                        dst.write(data)
                        await dst.drain()

        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))


async def _sleeping() -> int:
    """Backends of this database still running a ``pg_sleep``."""
    async with _session() as session:
        return int(
            await session.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND state = 'active' "
                    "AND pid <> pg_backend_pid() AND query LIKE '%pg_sleep%'"
                )
            )
        )


async def _sleep(session: AsyncSession) -> Any:
    await session.execute(text("SELECT pg_sleep(30)"))


def _limits(monkeypatch: pytest.MonkeyPatch, *, each: float, total: float) -> None:
    monkeypatch.setattr(metrics_sources, "DATABASE_READ_SECONDS", each)
    monkeypatch.setattr(metrics_sources, "DATABASE_SCRAPE_SECONDS", total)


async def _left_over() -> None:
    if bounded_reads._leaving:
        await asyncio.wait(set(bounded_reads._leaving), timeout=5)
    assert not bounded_reads._leaving


async def test_a_database_that_refuses_leaves_no_database_sample(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", _at(database_url(), _closed_port()))

    body = await _render()

    for name in DATABASE_SERIES:
        assert _samples(body, name) == {}, name
    assert _source_up(body)["database"] == 0
    assert _source_up(body)["redis"] == 1
    # Rules copied from an earlier release learn of this from build_info.
    assert _samples(body, "bomlens_portal_build_info") == {}
    # The other reads are not attempted, so they are not reported one by one.
    assert _samples(body, "bomlens_portal_metrics_optional_read_up") == {}
    # What does not come from the database is still there.
    assert _samples(body, "bomlens_portal_build_time_seconds")
    assert _samples(body, "bomlens_portal_vuln_db_refresh_interval_hours")


async def test_a_database_that_never_answers_does_not_hold_the_scrape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=0.5, total=1.0)
    async with _Proxy() as proxy:
        proxy.hang = True
        monkeypatch.setenv("DATABASE_URL", _at(database_url(), proxy.port))

        body = await asyncio.wait_for(_render(), 6)
        await _left_over()

    assert _source_up(body)["database"] == 0
    assert _samples(body, "bomlens_portal_projects_total") == {}


async def test_a_slow_read_leaves_nothing_running_on_the_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=0.5, total=3.0)
    monkeypatch.setattr(metrics_service, "_scans_by_status", _sleep)

    for _ in range(3):
        body = await asyncio.wait_for(_render(), 8)
        assert await _sleeping() == 0

    assert _samples(body, "bomlens_portal_scans_total") == {}


async def test_a_connection_that_went_silent_does_not_hide_a_server_that_is_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=0.5, total=1.0)
    async with _Proxy() as proxy:
        monkeypatch.setenv("DATABASE_URL", _at(database_url(), proxy.port))
        assert _source_up(await _render())["database"] == 1
        # Only the connections opened so far go silent; new ones work.
        proxy.frozen = set(range(proxy.opened))

        for _ in range(3):
            assert _source_up(await asyncio.wait_for(_render(), 6))["database"] == 1


async def test_a_server_that_goes_silent_during_a_read_is_disconnected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=0.5, total=1.0)
    async with _Proxy() as proxy:
        monkeypatch.setenv("DATABASE_URL", _at(database_url(), proxy.port))

        async def silent(own: AsyncSession) -> Any:
            proxy.hang = True
            return await own.execute(select(1))

        monkeypatch.setattr(metrics_service, "_scans_by_status", silent)
        body = await asyncio.wait_for(_render(), 8)
        await _left_over()

        # The next scrape reads again, on a connection of its own.
        proxy.hang = False
        monkeypatch.undo()
        monkeypatch.setenv("DATABASE_URL", _at(database_url(), proxy.port))
        assert _source_up(await _render())["database"] == 1

    assert _samples(body, "bomlens_portal_scans_total") == {}


async def test_scrapes_that_are_cancelled_leave_the_next_one_working(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=1.0, total=2.0)
    monkeypatch.setattr(metrics_service, "_scans_by_status", _sleep)

    for _ in range(6):
        call = asyncio.create_task(_render())
        await asyncio.sleep(0.1)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call

    # The run those callers shared ends by its own limits.
    assert metrics_service._run is not None
    await asyncio.wait_for(asyncio.shield(metrics_service._run), 8)
    await _left_over()
    assert await _sleeping() == 0

    monkeypatch.undo()
    body = await asyncio.wait_for(_render(), 8)
    assert _source_up(body)["database"] == 1
    assert _samples(body, "bomlens_portal_scans_total")


async def test_scrapes_that_arrive_together_share_one_render(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rendered = 0
    real = metrics_service._render

    async def counting() -> str:
        nonlocal rendered
        rendered += 1
        await asyncio.sleep(0.2)
        return await real()

    monkeypatch.setattr(metrics_service, "_render", counting)

    bodies = await asyncio.gather(*(_render() for _ in range(5)))

    assert rendered == 1
    assert len(set(bodies)) == 1


async def test_the_health_page_and_scrapes_do_not_starve_each_other() -> None:
    """Both use the same few connections; neither may read as an outage."""
    health, *bodies = await asyncio.gather(
        get_system_health(), *(_render() for _ in range(5))
    )
    assert isinstance(health, SystemHealthOut)

    assert next(c for c in health.components if c.name == "postgres").status == "ok"
    for body in bodies:
        assert _source_up(body)["database"] == 1


async def test_all_reads_together_stay_within_the_scrape_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=1.0, total=1.5)
    for name in ("_projects", "_scans_by_status", "_open_findings_by_severity"):
        monkeypatch.setattr(metrics_service, name, _sleep)
    for name in ("_approvals_pending", "_active_accounts", "_task_run_outcomes"):
        monkeypatch.setattr(metrics_service, name, _sleep)

    loop = asyncio.get_running_loop()
    started = loop.time()
    body = await asyncio.wait_for(_render(), 20)

    assert loop.time() - started < 4
    # What the alert rules use was read first.
    assert _source_up(body)["database"] == 1
    assert _samples(body, "bomlens_portal_schema_at_head") == {"": 1}


async def test_a_volume_that_hangs_does_not_use_up_the_database_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def hung() -> Any:
        await asyncio.sleep(2.5)
        raise TimeoutError

    _limits(monkeypatch, each=1.0, total=2.0)
    monkeypatch.setattr(metrics_service, "read_workspace_volume", hung)

    body = await _render()

    assert _source_up(body)["disk"] == 0
    assert _source_up(body)["database"] == 1
    reads = _samples(body, "bomlens_portal_metrics_optional_read_up")
    assert reads
    assert set(reads.values()) == {1}


def test_the_scrape_budget_is_under_a_prometheus_scrape_timeout() -> None:
    assert metrics_sources.DATABASE_SCRAPE_SECONDS + bounded_reads.GRACE_SECONDS < 10


async def test_a_slow_optional_read_is_not_a_database_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limits(monkeypatch, each=0.5, total=4.0)
    monkeypatch.setattr(metrics_service, "rematch_state_counts", _sleep)

    body = await _render()

    assert _source_up(body)["database"] == 1
    assert _samples(body, "bomlens_portal_rematch_scans") == {}
    reads = _samples(body, "bomlens_portal_metrics_optional_read_up")
    assert reads['read="rematch"'] == 0
    assert reads['read="scans"'] == 1
    assert _samples(body, "bomlens_portal_build_info")


@pytest.mark.parametrize(
    "name",
    ["read_backup_facts", "_schema_at_head", "_task_run_last_recorded", "lost_uploads"],
)
async def test_a_failed_read_behind_a_rule_marks_the_database(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    async def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("boom")

    target = (
        "services.admin_health_checks.read_backup_facts"
        if name == "read_backup_facts"
        else f"services.metrics_service.{name}"
    )
    monkeypatch.setattr(target, broken)

    assert _source_up(await _render())["database"] == 0


def test_every_optional_read_is_in_the_label_vocabulary() -> None:
    source = inspect.getsource(metrics_service)
    named = set(re.findall(r'reads\.optional\("([a-z_]+)"', source))

    assert named == set(metrics_sources.OPTIONAL_READS)


async def test_a_queue_that_cannot_be_read_is_not_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Redis answers the reads before, so only the queue read fails."""
    monkeypatch.setenv("QUEUE_BACKLOG_METRICS_ENABLED", "true")
    client = redis.Redis.from_url(redis_url())
    try:
        client.set("trustedoss.security_check", "not a list")
        body = await _render()
    finally:
        client.delete("trustedoss.security_check")

    assert _samples(body, "bomlens_portal_broker_queue_backlog") == {}
    assert _source_up(body)["redis"] == 0


async def test_one_failed_read_does_not_take_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def broken(session: AsyncSession) -> Any:
        await session.execute(select(1 / 0 * AuditLog.id))

    monkeypatch.setattr(metrics_service, "_scans_by_status", broken)

    body = await _render()

    assert _samples(body, "bomlens_portal_scans_total") == {}
    # The statement failed inside a transaction; the next read still works.
    assert _samples(body, "bomlens_portal_vulnerability_findings_open")
    assert _samples(body, "bomlens_portal_schema_at_head") == {"": 1}
    assert _samples(body, "bomlens_portal_build_info")
    assert _samples(body, "bomlens_portal_metrics_optional_read_up")['read="scans"'] == 0


@pytest.mark.parametrize("broken", ["refused", "silent"])
async def test_redis_that_cannot_be_read_is_not_an_empty_queue(
    monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    monkeypatch.setenv("QUEUE_BACKLOG_METRICS_ENABLED", "true")
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        port = silent.getsockname()[1] if broken == "silent" else _closed_port()
        monkeypatch.setenv("REDIS_URL", f"redis://127.0.0.1:{port}/0")

        body = await asyncio.wait_for(_render(), 8)

    assert _samples(body, "bomlens_portal_broker_queue_backlog") == {}
    assert _samples(body, "bomlens_portal_beat_last_published_timestamp_seconds") == {}
    assert _source_up(body)["redis"] == 0
    assert _source_up(body)["database"] == 1
    assert _samples(body, "bomlens_portal_scan_queue_wait_seconds")


async def test_the_queues_are_counted_when_redis_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QUEUE_BACKLOG_METRICS_ENABLED", "true")

    body = await _render()

    queues = _samples(body, "bomlens_portal_broker_queue_backlog")
    assert 'queue="trustedoss.scan"' in queues
    assert _source_up(body)["redis"] == 1


@pytest.fixture
async def no_recent_scans() -> AsyncIterator[None]:
    """Scans that other files left in the shared database started long ago.

    Some of those files store scans of a far future year, so the time is
    replaced and not moved by a fixed amount.
    """
    day = timedelta(days=1)
    async with _session() as session:
        rows = await session.execute(
            select(Scan.id, Scan.started_at).where(Scan.started_at > func.now() - day)
        )
        started = [{"id": scan_id, "started_at": at} for scan_id, at in rows]
        await session.execute(
            update(Scan)
            .where(Scan.id.in_([row["id"] for row in started]))
            .values(started_at=func.now() - 2 * day)
        )
        await session.commit()
    yield
    if started:
        async with _session() as session:
            await session.execute(update(Scan), started)
            await session.commit()


@pytest.mark.usefixtures("no_recent_scans")
async def test_engine_scans_are_counted_in_the_database_not_from_the_queue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reaper beat sends to the engine queue is not a waiting scan."""
    monkeypatch.setenv("QUEUE_BACKLOG_METRICS_ENABLED", "true")
    name = "bomlens_portal_engine_scans_queued"
    assert _samples(await _render(), name) == {}

    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    before = _samples(await _render(), name)[""]
    client = redis.Redis.from_url(redis_url())
    ids: list[uuid.UUID] = []
    try:
        client.rpush("trustedoss.engine", *["reaper"] * (int(before) + 20))
        async with _session() as session:
            org = await make_organization(session)
            team = await make_team(session, organization=org)
            for kind in ("source", "container"):
                project = await make_project(session, team=team)
                scan = await make_scan(session, project=project, status="queued", kind=kind)
                ids.append(scan.id)
            await session.commit()
        body = await _render()
        # Only source scans go to the engine here, so the container one is not counted.
        assert _samples(body, name)[""] == before + 1
        assert 'queue="trustedoss.engine"' not in _samples(
            body, "bomlens_portal_broker_queue_backlog"
        )

        other = "bomlens_portal_engine_queue_non_scan_messages"
        assert _samples(body, other)[""] == 19
        limit = scan_hard_time_limit_seconds()
        assert _samples(body, "bomlens_portal_engine_scan_time_limit_seconds") == {"": limit}
        started = "bomlens_portal_engine_scan_started_within_limit"

        async def start(scan_id: uuid.UUID, ago: float) -> None:
            async with _session() as session:
                scan = await session.get(Scan, scan_id)
                assert scan is not None
                scan.started_at = datetime.now(UTC) - timedelta(seconds=ago)
                await session.commit()

        # Neither a scan the engine does not run nor one from before the limit counts.
        assert _samples(body, started) == {"": 0}
        await start(ids[1], 0)
        await start(ids[0], limit + 60)
        assert _samples(await _render(), started) == {"": 0}
        await start(ids[0], limit - 60)
        assert _samples(await _render(), started) == {"": 1}

        monkeypatch.setenv("SCAN_CONTAINER_ENGINE", "bomlens")
        assert _samples(await _render(), name)[""] >= before + 2
    finally:
        client.delete("trustedoss.engine")
        async with _session() as session:
            for scan_id in ids:
                await session.delete(await session.get(Scan, scan_id))
            await session.commit()


async def test_beat_publishes_its_time_and_nothing_when_there_is_none() -> None:
    client = redis.Redis.from_url(redis_url())
    at = datetime.now(UTC) - timedelta(minutes=3)
    name = "bomlens_portal_beat_last_published_timestamp_seconds"
    try:
        client.set(BEAT_KEY, at.isoformat())
        assert _samples(await _render(), name) == {"": pytest.approx(at.timestamp())}

        client.delete(BEAT_KEY)
        body = await _render()
        assert _samples(body, name) == {}
        assert _source_up(body)["redis"] == 1

        client.set(BEAT_KEY, "not a time")
        body = await _render()
        assert _samples(body, name) == {}
        # Redis answered; only this value is unreadable.
        assert _source_up(body)["redis"] == 1
    finally:
        client.delete(BEAT_KEY)


async def test_the_build_worker_is_published_only_where_scans_need_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = redis.Redis.from_url(redis_url())
    name = "bomlens_portal_worker_build_answering"
    monkeypatch.setenv("SCAN_ENGINE", "inprocess")
    try:
        for answering in (2, 0):
            build_worker_status.record(answering)
            assert _samples(await _render(), name) == {"": answering}

        # Only the Go reachability analysis uses it here.
        monkeypatch.setenv("SCAN_ENGINE", "bomlens")
        assert _samples(await _render(), name) == {}

        # No report is not a worker-build that is gone.
        monkeypatch.setenv("SCAN_ENGINE", "inprocess")
        client.delete(build_worker_status._KEY)
        body = await _render()
        assert _samples(body, name) == {}
        assert _source_up(body)["redis"] == 1
    finally:
        client.delete(build_worker_status._KEY)


async def test_the_gate_repost_is_published_only_while_it_is_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = redis.Redis.from_url(redis_url())
    name = "bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds"
    at = datetime.now(UTC) - timedelta(minutes=2)
    try:
        client.set(REPOST_LAST_RUN_KEY, at.isoformat())
        assert _samples(await _render(), name) == {}

        monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
        assert _samples(await _render(), name) == {"": pytest.approx(at.timestamp())}

        client.delete(REPOST_LAST_RUN_KEY)
        assert _samples(await _render(), name) == {"": 0}
    finally:
        client.delete(REPOST_LAST_RUN_KEY)


async def test_backup_and_restore_times_come_from_their_audit_rows() -> None:
    completed = "bomlens_portal_backup_auto_last_completed_timestamp_seconds"
    restored = "bomlens_portal_backup_last_restored_timestamp_seconds"
    marker = str(uuid.uuid4())
    async with _session() as session:
        await make_organization(session)
        await session.commit()
        before = await _render()
        rows = [
            AuditLog(
                target_table="backups",
                target_id=marker,
                action=action,
                diff={"kind": kind},
                created_at=datetime.now(UTC) - timedelta(hours=hours),
            )
            for action, kind, hours in (
                ("backup.completed", "auto", 5),
                ("backup.completed", "manual", 1),
                ("backup.restored", "auto", 2),
            )
        ]
        session.add_all(rows)
        await session.commit()
        stamps = [r.created_at.timestamp() for r in rows]

        body = await _render()

    assert _samples(before, "bomlens_portal_installed_timestamp_seconds")
    # The newest of each: the manual backup an hour ago does not count.
    assert _samples(body, completed)[""] == pytest.approx(stamps[0], abs=1)
    assert _samples(body, restored)[""] == pytest.approx(stamps[2], abs=1)


async def test_the_export_series_need_a_destination_and_say_never_as_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    last_run = "bomlens_portal_audit_export_last_run_timestamp_seconds"
    advanced = "bomlens_portal_audit_export_last_advanced_timestamp_seconds"
    oldest = "bomlens_portal_audit_export_oldest_pending_timestamp_seconds"
    pending = "bomlens_portal_audit_export_pending_rows"
    names = (last_run, advanced, oldest, pending)
    destination = f"http://collector.invalid/{uuid.uuid4()}"

    body = await _render()
    assert all(_samples(body, name) == {} for name in names)

    monkeypatch.setenv("AUDIT_EXPORT_URL", destination)
    body = await _render()
    assert _samples(body, last_run) == {"": 0}
    assert all(_samples(body, name) == {} for name in (advanced, oldest, pending))
    assert "collector.invalid" not in body

    async with _session() as session:
        ran = datetime.now(UTC) - timedelta(minutes=4)
        session.add(
            AuditExportCursor(destination=destination, last_run_at=ran, updated_at=ran)
        )
        session.add(AuditLog(target_table="backups", target_id="x", action="t", diff={}))
        await session.commit()
        body = await _render()

    assert _samples(body, last_run)[""] == pytest.approx(ran.timestamp())
    assert _samples(body, advanced)[""] == pytest.approx(ran.timestamp())
    assert _samples(body, pending)[""] >= 1
    assert _samples(body, oldest)


async def test_a_schema_behind_the_release_reads_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(metrics_service, "_expected_heads", lambda: ("9999",))

    body = await _render()

    assert _samples(body, "bomlens_portal_schema_at_head") == {"": 0}
    assert _source_up(body)["database"] == 1


async def test_a_schema_revision_that_cannot_be_read_has_no_sample(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def unreadable(_session: AsyncSession, **_: object) -> Any:
        from core.readiness import ReadinessResult

        return ReadinessResult(ready=False, expected=(), current=(), error="nope")

    monkeypatch.setattr(metrics_service, "check_schema_readiness", unreadable)

    body = await _render()

    assert _samples(body, "bomlens_portal_schema_at_head") == {}
    assert _source_up(body)["database"] == 0


async def test_an_unreadable_workspace_is_not_an_empty_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    name = "bomlens_portal_workspace_disk_used_ratio"
    monkeypatch.setenv("WORKSPACE_HOST_PATH", "/nonexistent/workspace")
    body = await _render()
    assert _samples(body, name) == {}
    assert _source_up(body)["disk"] == 0

    monkeypatch.setenv("WORKSPACE_HOST_PATH", "/")
    body = await _render()
    assert _samples(body, name)[""] > 0
    assert _source_up(body)["disk"] == 1


@pytest.mark.parametrize(("key", "value"), [(STREAKS_KEY, "str"), (CONSISTENCY_KEY, "list")])
async def test_a_redis_value_that_fails_to_read_marks_redis(key: str, value: str) -> None:
    client = redis.Redis.from_url(redis_url())
    try:
        client.delete(key)
        if value == "str":
            client.set(key, "not a hash")
        else:
            client.rpush(key, "not a string")
        body = await _render()
    finally:
        client.delete(key)

    assert _source_up(body)["redis"] == 0


async def test_a_vulnerability_database_that_cannot_be_read_takes_only_its_series(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken() -> Any:
        raise OSError("gone")

    monkeypatch.setattr(metrics_service, "get_trivy_db_status_cached", broken)

    body = await _render()

    assert _samples(body, "bomlens_portal_vuln_db_last_update_timestamp_seconds") == {}
    assert _samples(body, "bomlens_portal_vuln_db_refresh_interval_hours") == {}
    assert _source_up(body)["disk"] == 0
    assert _samples(body, "bomlens_portal_projects_total")


async def test_beat_publishes_when_it_started() -> None:
    client = redis.Redis.from_url(redis_url())
    at = datetime.now(UTC) - timedelta(minutes=2)
    name = "bomlens_portal_beat_started_timestamp_seconds"
    try:
        client.set(STARTED_KEY, at.isoformat())
        assert _samples(await _render(), name) == {"": pytest.approx(at.timestamp())}
        client.delete(STARTED_KEY)
        assert _samples(await _render(), name) == {}
    finally:
        client.delete(STARTED_KEY)


async def test_the_export_lag_is_published_with_a_destination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    name = "bomlens_portal_audit_export_lag_seconds"
    monkeypatch.setenv("AUDIT_EXPORT_LAG_SECONDS", "3600")
    assert _samples(await _render(), name) == {}

    monkeypatch.setenv("AUDIT_EXPORT_URL", f"http://collector.invalid/{uuid.uuid4()}")
    assert _samples(await _render(), name) == {"": 3600}


async def test_a_lost_upload_is_counted() -> None:
    name = "bomlens_portal_rematch_uploads_without_original"
    before = _samples(await _render(), name)[""]
    async with _session() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="succeeded", kind="sbom")
        scan.completed_at = datetime.now(UTC)
        scan.rematch_skip_reason = REASON_NO_STORED_SBOM
        await session.commit()
        scan_id = scan.id
    try:
        assert _samples(await _render(), name)[""] == before + 1
    finally:
        async with _session() as session:
            await session.delete(await session.get(Scan, scan_id))
            await session.commit()
