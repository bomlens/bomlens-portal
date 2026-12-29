# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reads for the health page and ``/metrics`` that end even when a store hangs.

Both are read on a timer, and most needed while something is broken. A read
that waits without limit, or leaves a connection or a thread behind each time,
adds an outage to the one it should report.

**Database** (:class:`DatabaseReads`). A connection of its own, outside the
request pool: a hung server cannot use up the pool, and a pooled connection
that hangs cannot hide a server that is back. Two limits, because either one
alone leaks:

* the *server* ends the statement (``statement_timeout``, ``lock_timeout``).
  Closing the socket does not do that: PostgreSQL runs a query to its end
  before it notices, so one slow query per scrape would pile up;
* this side ends the *wait*, a little later, for a server that says nothing.
  It closes the socket and waits for nothing: cancelling an asyncpg query
  opens a second connection to the same silent server, with no limit.

The server limits are set per transaction and not as connection parameters. A
connection pooler may refuse unknown startup parameters, and would hand a
session-level value on to the next client.

**Blocking clients** (:func:`blocking_read`). A thread cannot be stopped, so
the calls bring their own socket timeouts, and a read that is still running is
joined, never started twice. The threads left are therefore at most one per
name, however often the page is asked for.
"""

from __future__ import annotations

import asyncio
import contextvars
import threading
from collections.abc import Awaitable, Callable
from concurrent.futures import Future
from typing import Any, Final, Self, TypeVar
from weakref import WeakKeyDictionary

import structlog
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from core.config import database_url
from core.db_errors import ENGINE_OPTIONS

log = structlog.get_logger("services.bounded_reads")

T = TypeVar("T")

#: Connections one process may hold open for these reads.
MAX_CONNECTIONS: Final = 3
#: How much longer than the server this side waits. The server's own answer
#: ("cancelled") says more, and leaves the connection usable.
GRACE_SECONDS: Final = 1.0
#: ``query_canceled`` and ``lock_not_available``.
_SERVER_ENDED_IT: Final = frozenset({"57014", "55P03"})


class NoFreeConnection(TimeoutError):
    """All :data:`MAX_CONNECTIONS` stayed in use. Says nothing about the server."""


#: Per event loop, because a semaphore belongs to the loop it waits on.
_slots: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = WeakKeyDictionary()
#: Reads whose connection was closed under them, until they have ended.
_leaving: set[asyncio.Task[None]] = set()


class DatabaseReads:
    """One caller's reads, in sequence, over one connection of their own.

    ::

        async with DatabaseReads(each=5, total=10) as database:
            count = await database.read(count_scans)

    :meth:`read` raises ``TimeoutError`` when a limit is reached, and what the
    read raised otherwise. Each read has its own transaction, rolled back at
    the end, so a failed one does not touch the next. A read must not write.
    """

    def __init__(self, *, each: float, total: float) -> None:
        self._each = each
        self._total = total
        self._deadline: float | None = None
        self._slot: asyncio.Semaphore | None = None
        self._connection: AsyncConnection | None = None
        #: The asyncpg connection, from the moment there is one.
        self._driver: Any = None
        #: Why no connection could be opened. Not tried again: the rest of the
        #: reads would each wait for the same silence.
        self._refused: Exception | None = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        connection, driver = self._connection, self._driver
        self._connection = self._driver = None
        if connection is None and driver is not None:
            # Connected, then refused while SQLAlchemy set the connection up:
            # nobody else closes it.
            driver.terminate()
        closing = None if connection is None else self._leave(connection.close())
        try:
            if closing is not None:
                await asyncio.wait({closing}, timeout=GRACE_SECONDS)
        finally:
            # A server that went silent since the last read. asyncpg drops the
            # socket when its close is cancelled; ``terminate()`` does nothing
            # once a close has begun.
            if closing is not None and not closing.done():
                closing.cancel()
            if self._slot is not None:
                self._slot.release()
                self._slot = None

    async def read(self, work: Callable[[AsyncSession], Awaitable[T]]) -> T:
        loop = asyncio.get_running_loop()
        if self._deadline is None:
            self._deadline = loop.time() + self._total
        if self._refused is not None:
            raise self._refused
        if self._slot is None:
            await self._take_slot(self._deadline - loop.time())
        budget = min(self._each, self._deadline - loop.time())
        if budget <= 0:
            raise TimeoutError("the time for all database reads is used up")

        task = asyncio.create_task(self._run(work, budget))
        try:
            done, _ = await asyncio.wait({task}, timeout=budget + GRACE_SECONDS)
        except asyncio.CancelledError:
            self._abandon(task)
            raise
        if not done:
            if self._connection is None:
                self._refused = TimeoutError("the database did not accept a connection in time")
            self._abandon(task)
            raise TimeoutError("the database did not answer in time")
        try:
            return task.result()
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) in _SERVER_ENDED_IT:
                raise TimeoutError("the database ended the read at its time limit") from exc
            raise

    async def _take_slot(self, seconds: float) -> None:
        slots = _slots.setdefault(
            asyncio.get_running_loop(), asyncio.Semaphore(MAX_CONNECTIONS)
        )
        try:
            await asyncio.wait_for(slots.acquire(), max(seconds, 0))
        except TimeoutError as exc:
            raise NoFreeConnection("no connection for this read came free in time") from exc
        self._slot = slots

    async def _run(self, work: Callable[[AsyncSession], Awaitable[T]], budget: float) -> T:
        if self._connection is None:
            try:
                self._connection = await self._open(budget)
            except Exception as exc:
                self._refused = exc
                raise
        async with AsyncSession(self._connection, expire_on_commit=False) as session:
            milliseconds = max(int(budget * 1000), 1)
            await session.execute(
                text(
                    "SELECT set_config('statement_timeout', :statement, true),"
                    " set_config('lock_timeout', :lock, true)"
                ),
                # A held lock gives up first, and leaves time to say so.
                {"statement": str(milliseconds), "lock": str(max(milliseconds // 2, 1))},
            )
            result = await work(session)
            await self._end(session)
            return result

    async def _end(self, session: AsyncSession) -> None:
        """Nothing: leaving the session's block rolls back."""

    async def _open(self, budget: float) -> AsyncConnection:
        # The runtime role's address, as the request pool uses: an install
        # with separate roles must not read as the owner here.
        engine = create_async_engine(
            database_url(),
            **ENGINE_OPTIONS,
            poolclass=NullPool,
            connect_args={"timeout": budget},
        )

        # First in line: SQLAlchemy's own listeners query the new connection,
        # and one that hangs there has to be closable too.
        @event.listens_for(engine.sync_engine, "connect", insert=True)
        def _hold(adapted: Any, _record: Any) -> None:
            self._driver = adapted.driver_connection

        return await engine.connect()

    def _abandon(self, task: asyncio.Task[Any]) -> None:
        """Close the connection from this side, and wait for nothing."""
        connection, driver = self._connection, self._driver
        self._connection = self._driver = None
        # Before the cancel: with the socket gone, asyncpg has nothing to send
        # a cancel request about.
        if driver is not None:
            driver.terminate()
        task.cancel()

        async def finish() -> None:
            await asyncio.wait({task})
            if not task.cancelled():
                task.exception()
            if connection is not None:
                await connection.close()

        self._leave(finish())

    @staticmethod
    def _leave(ending: Awaitable[None]) -> asyncio.Task[None]:
        async def quietly() -> None:
            try:
                await ending
            except Exception as exc:  # noqa: BLE001 - the connection is gone already
                log.info("bounded_reads.close_failed", error_type=type(exc).__name__)

        task = asyncio.create_task(quietly())
        _leaving.add(task)
        task.add_done_callback(_leaving.discard)
        return task


class _DatabaseWrite(DatabaseReads):
    """One transaction that is committed. Takes no slot from the reads."""

    async def _take_slot(self, seconds: float) -> None:
        return None

    async def _end(self, session: AsyncSession) -> None:
        await session.commit()


async def bounded_write(work: Callable[[AsyncSession], Awaitable[T]], *, seconds: float) -> T:
    """Commit what ``work`` did, or raise, within ``seconds`` and the grace.

    For a write that has to be on record before an answer leaves. When it runs
    out of time during the commit, whether the row is there is not known.
    """
    async with _DatabaseWrite(each=seconds, total=seconds) as database:
        return await database.read(work)


_threads_lock = threading.Lock()
#: The blocking reads that are running, by name.
_threads: dict[str, Future[Any]] = {}


async def blocking_read(name: str, read: Callable[[], T], *, seconds: float) -> T:
    """``read()`` in a thread, or ``TimeoutError`` after ``seconds``.

    While a read called ``name`` is running, this waits for that one's result
    instead of starting another, so one name must always mean one question.
    The threads are daemons of their own: they do not take the default
    executor's places from the requests, or hold up a shutdown.
    """
    with _threads_lock:
        running = _threads.get(name)
        if running is None:
            running = Future()
            running.set_running_or_notify_cancel()
            thread = threading.Thread(
                target=contextvars.copy_context().run,
                args=(_carry_out, name, running, read),
                name=f"bounded-read-{name}",
                daemon=True,
            )
            thread.start()
            _threads[name] = running
    mine = asyncio.wrap_future(running)
    try:
        done, _ = await asyncio.wait({mine}, timeout=seconds)
    finally:
        # Only this wait: a running thread's future cannot be cancelled.
        if not mine.done():
            mine.cancel()
    if not done:
        raise TimeoutError(f"{name} did not answer in time")
    result: T = mine.result()
    return result


def _carry_out(name: str, running: Future[Any], read: Callable[[], Any]) -> None:
    result: Any = None
    error: BaseException | None = None
    try:
        result = read()
    except BaseException as exc:  # noqa: BLE001 - handed to whoever waits
        error = exc
    # Forgotten before it is answered, so whoever asks next gets a new read.
    # The lock also waits for the caller to have entered it.
    with _threads_lock:
        _threads.pop(name, None)
    if error is not None:
        running.set_exception(error)
    else:
        running.set_result(result)


__all__ = [
    "GRACE_SECONDS",
    "MAX_CONNECTIONS",
    "DatabaseReads",
    "NoFreeConnection",
    "blocking_read",
    "bounded_write",
]
