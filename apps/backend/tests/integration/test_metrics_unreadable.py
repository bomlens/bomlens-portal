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
import re
import socket
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pytest
import redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.config import database_url, redis_url
from models import AuditLog
from models.audit_export import AuditExportCursor
from services import metrics_service, metrics_sources
from services.beat_signal import REDIS_KEY as BEAT_KEY
from services.gate_verdict_triggers import REPOST_LAST_RUN_KEY
from tests._db_required import migrate_to_head
from tests._helpers import make_organization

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
async def _session(url: str | None = None) -> AsyncIterator[AsyncSession]:
    # ``pool_pre_ping`` as the application's engine has it.
    engine = create_async_engine(url or database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with factory() as session:
            yield session
    finally:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(engine.dispose(), 2)


async def _render(url: str | None = None) -> str:
    async with _session(url) as session:
        return await metrics_service.render_metrics(session)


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
    """Forwards to the database until ``hang`` is set, then swallows bytes."""

    def __init__(self) -> None:
        target = urlsplit(database_url())
        self.target = (target.hostname or "localhost", target.port or 5432)
        self.hang = False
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
        up_reader, up_writer = await asyncio.open_connection(*self.target)
        self._writers += [writer, up_writer]

        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            with contextlib.suppress(Exception):
                while data := await src.read(65536):
                    if not self.hang:
                        dst.write(data)
                        await dst.drain()

        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))


async def test_a_database_that_refuses_leaves_no_database_sample() -> None:
    body = await _render(_at(database_url(), _closed_port()))

    for name in DATABASE_SERIES:
        assert _samples(body, name) == {}, name
    assert _source_up(body) == {"database": 0, "redis": 1, "disk": _source_up(body)["disk"]}
    # Rules copied from an earlier release learn of this from build_info.
    assert _samples(body, "bomlens_portal_build_info") == {}
    # What does not come from the database is still there.
    assert _samples(body, "bomlens_portal_build_time_seconds")
    assert _samples(body, "bomlens_portal_vuln_db_refresh_interval_hours")


@pytest.mark.parametrize("pooled", [True, False], ids=["pooled", "new-connection"])
async def test_a_database_that_stops_answering_does_not_hold_the_scrape(
    monkeypatch: pytest.MonkeyPatch, pooled: bool
) -> None:
    monkeypatch.setattr(metrics_sources, "DATABASE_READ_SECONDS", 0.5)
    monkeypatch.setattr(metrics_sources, "DATABASE_SCRAPE_SECONDS", 1.0)
    async with _Proxy() as proxy, _session(_at(database_url(), proxy.port)) as session:
        if pooled:
            # The pool now holds a connection, which the next checkout pings.
            async with AsyncSession(session.bind) as warm, AsyncSession(session.bind) as two:
                await warm.execute(select(1))
                await two.execute(select(1))
        proxy.hang = True

        # Not ``wait_for``: it would wait for the cancelled call as well.
        call = asyncio.create_task(metrics_service.render_metrics(session))
        done, _ = await asyncio.wait({call}, timeout=6)
        if not done:
            proxy.drop()
            await asyncio.wait({call}, timeout=5)
            pytest.fail("the scrape was still waiting for a silent server")
        body = call.result()
        # A second scrape must not queue up behind the first.
        again = asyncio.create_task(metrics_service.render_metrics(session))
        done, _ = await asyncio.wait({again}, timeout=6)
        assert done
        assert len(metrics_sources._stuck) <= 1
        proxy.drop()
        if metrics_sources._stuck:
            await asyncio.wait(set(metrics_sources._stuck), timeout=5)

    assert _source_up(body)["database"] == 0
    assert _samples(body, "bomlens_portal_projects_total") == {}
    assert _samples(body, "bomlens_portal_build_info") == {}
    assert _source_up(again.result())["database"] == 0


async def test_a_server_that_goes_silent_during_a_read_is_disconnected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(metrics_sources, "DATABASE_READ_SECONDS", 0.5)
    monkeypatch.setattr(metrics_sources, "DATABASE_SCRAPE_SECONDS", 1.0)
    async with _Proxy() as proxy, _session(_at(database_url(), proxy.port)) as session:

        async def silent(own: AsyncSession) -> Any:
            proxy.hang = True
            return await own.execute(select(1))

        monkeypatch.setattr(metrics_service, "_scans_by_status", silent)
        call = asyncio.create_task(metrics_service.render_metrics(session))
        done, _ = await asyncio.wait({call}, timeout=6)
        stuck = len(metrics_sources._stuck)
        proxy.drop()
        await asyncio.wait({call}, timeout=5)

    assert done, "the scrape was still waiting for a silent server"
    # Closing the connection from this side ended the read; nothing is left.
    assert stuck == 0
    assert _samples(call.result(), "bomlens_portal_scans_total") == {}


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
    assert _source_up(body)["database"] == 0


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
    assert 'queue="trustedoss.engine"' not in queues
    assert _source_up(body)["redis"] == 1


async def test_the_engine_queue_is_listed_where_the_engine_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QUEUE_BACKLOG_METRICS_ENABLED", "true")
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")

    body = await _render()

    assert 'queue="trustedoss.engine"' in _samples(body, "bomlens_portal_broker_queue_backlog")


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
        before = await metrics_service.render_metrics(session)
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

        body = await metrics_service.render_metrics(session)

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
        body = await metrics_service.render_metrics(session)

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
