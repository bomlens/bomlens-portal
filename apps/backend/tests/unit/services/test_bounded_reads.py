# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``services.bounded_reads`` against a real PostgreSQL that is slow, locked,
silent, refusing and back again.

Every case ends with the same question: is anything left? Connections are
counted at a proxy in front of the server, statements in ``pg_stat_activity``,
threads in this process.
"""

from __future__ import annotations

import asyncio
import gc
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from services import bounded_reads
from services.bounded_reads import DatabaseReads, NoFreeConnection, blocking_read
from tests._db_required import require_database_url
from tests._stalling_proxy import StallingProxy, stalling_proxy

pytestmark = pytest.mark.integration


@pytest.fixture
def server() -> str:
    """The server's own address, read before ``proxy`` puts itself in front."""
    return require_database_url()


@pytest.fixture
def proxy(server: str, monkeypatch: pytest.MonkeyPatch) -> Iterator[StallingProxy]:
    """The database address the module reads now leads through a proxy."""
    monkeypatch.delenv("DATABASE_URL_APP", raising=False)
    url = make_url(server)
    with stalling_proxy(url.host or "localhost", url.port or 5432) as opened:
        through = url.set(host="127.0.0.1", port=opened.port)
        monkeypatch.setenv("DATABASE_URL", through.render_as_string(hide_password=False))
        yield opened


@pytest.fixture
async def direct(server: str) -> AsyncIterator[AsyncEngine]:
    """The same database, not through the proxy."""
    engine = create_async_engine(server)
    yield engine
    await engine.dispose()


async def _one(session: AsyncSession) -> int:
    return int((await session.execute(text("SELECT 1"))).scalar_one())


def _sleep(tag: str, seconds: float) -> Any:
    async def read(session: AsyncSession) -> None:
        await session.execute(text(f"SELECT pg_sleep({seconds}) /* {tag} */"))

    return read


async def _running(engine: AsyncEngine, tag: str) -> int:
    async with engine.connect() as connection:
        found = await connection.execute(
            text(
                "SELECT count(*) FROM pg_stat_activity WHERE state = 'active'"
                " AND pid <> pg_backend_pid() AND query LIKE :tag"
            ),
            {"tag": f"%{tag}%"},
        )
        return int(found.scalar_one())


async def _nothing_left(proxy: StallingProxy) -> None:
    """No connection, no task and no slot is held, within a second."""
    for _ in range(50):
        if not proxy.open_connections and not bounded_reads._leaving:
            break
        await asyncio.sleep(0.02)
    assert proxy.open_connections == 0
    assert not bounded_reads._leaving
    others = asyncio.all_tasks() - {asyncio.current_task()}
    assert not others, others
    slots = bounded_reads._slots.get(asyncio.get_running_loop())
    assert slots is None or slots._value == bounded_reads.MAX_CONNECTIONS


async def test_reads_share_one_connection_and_leave_none(proxy: StallingProxy) -> None:
    async with DatabaseReads(each=2, total=5) as database:
        assert [await database.read(_one) for _ in range(3)] == [1, 1, 1]
        assert proxy.accepted == 1
    await _nothing_left(proxy)


async def test_a_failed_read_does_not_touch_the_next(proxy: StallingProxy) -> None:
    async def broken(session: AsyncSession) -> None:
        await session.execute(text("SELECT no_such_column"))

    async with DatabaseReads(each=2, total=5) as database:
        with pytest.raises(Exception, match="no_such_column"):
            await database.read(broken)
        assert await database.read(_one) == 1
    await _nothing_left(proxy)


async def test_a_slow_query_ends_on_the_server_and_the_next_read_works(
    proxy: StallingProxy, direct: AsyncEngine
) -> None:
    """Closing the socket would leave the query running there."""
    tag = f"slow-{uuid.uuid4().hex}"
    for _ in range(3):
        async with DatabaseReads(each=0.4, total=5) as database:
            with pytest.raises(TimeoutError):
                await database.read(_sleep(tag, 20))
            assert await _running(direct, tag) == 0
            # The same connection: the server answered, so it is not dropped.
            assert await database.read(_one) == 1
    assert proxy.accepted == 3
    await _nothing_left(proxy)


async def test_a_held_lock_ends_before_the_statement_limit(
    proxy: StallingProxy, direct: AsyncEngine
) -> None:
    table = f"locked_{uuid.uuid4().hex[:8]}"

    async def count(session: AsyncSession) -> None:
        await session.execute(text(f"SELECT count(*) FROM {table}"))

    async with direct.begin() as owner:
        await owner.execute(text(f"CREATE TABLE {table} (id int)"))
    try:
        async with direct.begin() as holder:
            await holder.execute(text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
            started = time.monotonic()
            async with DatabaseReads(each=2, total=5) as database:
                with pytest.raises(TimeoutError):
                    await database.read(count)
                assert time.monotonic() - started < 1.8
                assert await database.read(_one) == 1
    finally:
        async with direct.begin() as owner:
            await owner.execute(text(f"DROP TABLE {table}"))
    await _nothing_left(proxy)


async def test_a_connection_that_goes_silent_is_dropped_and_the_rest_reads_on(
    proxy: StallingProxy,
) -> None:
    async with DatabaseReads(each=0.4, total=6) as database:
        assert await database.read(_one) == 1
        proxy.stall_open_connections()
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            await database.read(_one)
        assert time.monotonic() - started < 0.4 + bounded_reads.GRACE_SECONDS + 0.5
        # Only that connection hung, so the next read gets a new one.
        assert await database.read(_one) == 1
        assert proxy.accepted == 2
    await _nothing_left(proxy)


@pytest.mark.parametrize("chunks", range(9))
async def test_silence_at_any_point_of_a_connection_leaves_nothing(
    proxy: StallingProxy, chunks: int
) -> None:
    """From the first byte through sign-in and set-up to the query."""
    proxy.stall_after = chunks
    started = time.monotonic()
    async with DatabaseReads(each=0.3, total=1.5) as database:
        for _ in range(4):
            with pytest.raises(TimeoutError):
                while True:
                    await database.read(_one)
    assert time.monotonic() - started < 1.5 + 2 * bounded_reads.GRACE_SECONDS + 0.5
    # A cancel request would be one more connection per silent query.
    assert proxy.accepted <= 5
    await _nothing_left(proxy)

    proxy.stall_after = None
    async with DatabaseReads(each=2, total=5) as database:
        assert await database.read(_one) == 1
    await _nothing_left(proxy)


async def test_silence_after_the_last_read_leaves_nothing(proxy: StallingProxy) -> None:
    async with DatabaseReads(each=2, total=5) as database:
        assert await database.read(_one) == 1
        proxy.stalled = True
    await _nothing_left(proxy)


async def test_a_connection_refused_during_set_up_is_closed(
    proxy: StallingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As a pooler that takes the sign-in and then rejects the first query."""
    from sqlalchemy.dialects.postgresql.asyncpg import PGDialect_asyncpg

    def refuse(*_args: Any) -> None:
        raise RuntimeError("no")

    monkeypatch.setattr(PGDialect_asyncpg, "initialize", refuse)
    gc.disable()
    try:
        async with DatabaseReads(each=2, total=5) as database:
            with pytest.raises(RuntimeError):
                await database.read(_one)
        assert proxy.accepted == 1
        await _nothing_left(proxy)
    finally:
        gc.enable()


async def test_a_refused_connection_is_not_tried_again(
    proxy: StallingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://a:b@127.0.0.1:1/none")
    started = time.monotonic()
    async with DatabaseReads(each=2, total=5) as database:
        for _ in range(3):
            with pytest.raises(OSError):
                await database.read(_one)
    assert time.monotonic() - started < 1
    await _nothing_left(proxy)


async def test_a_silent_server_costs_the_reads_after_it_nothing(proxy: StallingProxy) -> None:
    proxy.stalled = True
    async with DatabaseReads(each=0.3, total=20) as database:
        with pytest.raises(TimeoutError):
            await database.read(_one)
        started = time.monotonic()
        for _ in range(10):
            with pytest.raises(TimeoutError):
                await database.read(_one)
        assert time.monotonic() - started < 0.2
    assert proxy.accepted == 1
    await _nothing_left(proxy)


async def test_many_callers_share_a_few_connections(
    proxy: StallingProxy, direct: AsyncEngine
) -> None:
    most = 0

    async def caller() -> int:
        nonlocal most
        async with DatabaseReads(each=5, total=10) as database:
            found = await database.read(_one)
            most = max(most, proxy.open_connections)
            await asyncio.sleep(0.05)
            return found

    assert await asyncio.gather(*(caller() for _ in range(15))) == [1] * 15
    assert most == bounded_reads.MAX_CONNECTIONS
    await _nothing_left(proxy)


async def test_many_callers_of_a_silent_server_all_end_and_it_recovers(
    proxy: StallingProxy,
) -> None:
    proxy.stalled = True

    async def caller() -> BaseException | None:
        try:
            async with DatabaseReads(each=0.3, total=1) as database:
                await database.read(_one)
        except TimeoutError as exc:
            return exc
        return None

    started = time.monotonic()
    ended = await asyncio.gather(*(caller() for _ in range(15)))
    assert time.monotonic() - started < 3.5
    assert all(isinstance(error, TimeoutError) for error in ended)
    assert any(isinstance(error, NoFreeConnection) for error in ended)
    await _nothing_left(proxy)

    proxy.stalled = False
    async with DatabaseReads(each=2, total=5) as database:
        assert await database.read(_one) == 1


@pytest.mark.parametrize("silent", [False, True])
async def test_a_cancelled_caller_leaves_nothing(
    proxy: StallingProxy, direct: AsyncEngine, silent: bool
) -> None:
    tag = f"cancelled-{uuid.uuid4().hex}"

    async def caller() -> None:
        async with DatabaseReads(each=1, total=5) as database:
            await database.read(_one)
            await database.read(_sleep(tag, 20))

    for _ in range(6):
        task = asyncio.create_task(caller())
        for _ in range(100):
            if await _running(direct, tag):
                break
            await asyncio.sleep(0.02)
        if silent:
            proxy.stall_open_connections()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _nothing_left(proxy)
    # The server ends them by itself, at the limit they were given.
    await asyncio.sleep(1.2)
    assert await _running(direct, tag) == 0


async def test_the_read_uses_the_runtime_role(
    proxy: StallingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With separate roles DATABASE_URL_APP is the only address to read with."""
    import os

    monkeypatch.setenv("DATABASE_URL_APP", os.environ["DATABASE_URL"])
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://owner:x@127.0.0.1:1/none")
    monkeypatch.setenv("DATABASE_URL_OWNER", "postgresql+asyncpg://owner:x@127.0.0.1:1/none")
    async with DatabaseReads(each=2, total=5) as database:
        assert await database.read(_one) == 1
    assert proxy.accepted == 1


# ---------------------------------------------------------------------------
# Blocking reads
# ---------------------------------------------------------------------------


def _read_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name.startswith("bounded-read-")]


async def test_a_blocking_read_that_hangs_keeps_one_thread_however_often_it_is_asked() -> None:
    release = threading.Event()
    started: list[int] = []

    def hangs() -> str:
        started.append(1)
        release.wait(30)
        return "late"

    try:
        for _ in range(3):
            ended = await asyncio.gather(
                *(blocking_read("hangs", hangs, seconds=0.05) for _ in range(10)),
                return_exceptions=True,
            )
            assert all(isinstance(error, TimeoutError) for error in ended)
        assert (len(started), len(_read_threads())) == (1, 1)
        # Another name is not held up by it.
        assert await blocking_read("quick", lambda: 7, seconds=1) == 7
    finally:
        release.set()
    for _ in range(100):
        if not _read_threads():
            break
        await asyncio.sleep(0.01)
    assert not _read_threads() and not bounded_reads._threads
    assert await blocking_read("hangs", lambda: "new", seconds=1) == "new"


async def test_a_blocking_read_raises_what_the_read_raised() -> None:
    def breaks() -> None:
        raise ValueError("said by the read")

    for _ in range(2):
        with pytest.raises(ValueError, match="said by the read"):
            await blocking_read("breaks", breaks, seconds=1)
