# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reading for ``/metrics`` so that one stopped store does not stop the scrape.

A value that could not be read produces no sample. A zero or an empty result
would be read by a collector as "nothing is wrong", which is the one answer a
failed read must not give. Which stores answered is published as its own
series (``bomlens_portal_metrics_source_up``).

Nothing here waits without limit: every database read has a time budget, the
reads share one, and once Redis or the database has failed to answer it is not
asked again in the same scrape.

A server that stops answering needs more than a timeout: cancelling a call
waits for the server too. So each read runs as its own task on its own
session, the connection is closed from this side when the budget is spent, and
a task that still does not end (stuck before there was a connection to close)
is left behind. While one is left, the database is not asked again, so a hung
server holds one pooled connection and not one per scrape.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any, Final, TypeVar

import redis as _redis
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

log = structlog.get_logger("services.metrics")

#: The closed vocabulary of the ``source`` label.
SOURCES: Final = ("database", "redis", "disk")

#: One database read may take this long, and all of them together this long.
#: Both sit under the ten seconds a Prometheus scrape waits by default.
DATABASE_READ_SECONDS = 5.0
DATABASE_SCRAPE_SECONDS = 8.0
#: How long a cancelled read has to end before it is left behind.
_CANCEL_SECONDS = 0.5

#: Reads left behind by an earlier scrape, until they end.
_stuck: set[asyncio.Task[Any]] = set()

T = TypeVar("T")


def _forget(task: asyncio.Task[Any]) -> None:
    _stuck.discard(task)
    if not task.cancelled():
        task.exception()


class SourceReads:
    """The reads of one scrape, and which stores answered them."""

    def __init__(self, session: AsyncSession) -> None:
        #: Only its engine is used; the reads have sessions of their own.
        self._bind = session.bind
        self._deadline: float | None = None
        #: Whether the database answered at all (see :meth:`probe_database`).
        self.database_answers = True
        self.up = dict.fromkeys(SOURCES, True)

    async def probe_database(self) -> bool:
        """Ask the database once. When it does not answer, skip its reads."""

        async def one(session: AsyncSession) -> int:
            return int((await session.execute(text("SELECT 1"))).scalar_one())

        self.database_answers = await self.database("probe", one) is not None
        return self.database_answers

    async def database(
        self, what: str, read: Callable[[AsyncSession], Awaitable[T]]
    ) -> T | None:
        """``read``'s result, or ``None`` when the database could not be read.

        Ends the transaction either way, so a failed statement does not abort
        the reads after it.
        """
        loop = asyncio.get_running_loop()
        if self._deadline is None:
            self._deadline = loop.time() + DATABASE_SCRAPE_SECONDS
        budget = min(DATABASE_READ_SECONDS, self._deadline - loop.time())
        if not self.database_answers or budget <= 0 or any(not t.done() for t in _stuck):
            self.up["database"] = False
            return None

        drop: list[Callable[[], None]] = []

        async def run() -> T:
            async with AsyncSession(self._bind, expire_on_commit=False) as session:
                connection = await session.connection()
                raw: Any = (await connection.get_raw_connection()).driver_connection
                drop.append(raw.terminate)
                # Leaving the block rolls back: these reads change nothing.
                return await read(session)

        task = asyncio.create_task(run())
        try:
            done, _ = await asyncio.wait({task}, timeout=budget)
        except asyncio.CancelledError:
            task.cancel()
            raise
        if not done:
            self.up["database"] = False
            log.warning("metrics_database_read_timed_out", read=what)
            await self._abandon(task, drop)
            return None
        try:
            return task.result()
        except Exception as exc:  # noqa: BLE001 - one read must not stop the scrape
            self.up["database"] = False
            log.warning("metrics_database_read_failed", read=what, error_type=type(exc).__name__)
            return None

    async def _abandon(self, task: asyncio.Task[Any], drop: list[Callable[[], None]]) -> None:
        task.cancel()
        for terminate in drop:
            terminate()
        done, _ = await asyncio.wait({task}, timeout=_CANCEL_SECONDS)
        if done:
            if not task.cancelled():
                task.exception()  # read it, so asyncio does not report it lost
            return
        self.database_answers = False
        _stuck.add(task)
        task.add_done_callback(_forget)

    async def redis(self, what: str, read: Callable[[], T]) -> T | None:
        """``read``'s result, or ``None``. ``read`` blocks and runs in a thread.

        A Redis error marks Redis as not answering and ends its reads for this
        scrape. Any other error (a value nobody here wrote) costs one sample.
        """
        if not self.up["redis"]:
            return None
        try:
            return await asyncio.to_thread(read)
        except (_redis.RedisError, OSError) as exc:
            self.up["redis"] = False
            log.warning("metrics_redis_read_failed", read=what, error_type=type(exc).__name__)
        except Exception as exc:  # noqa: BLE001
            log.warning("metrics_redis_value_unreadable", read=what, error_type=type(exc).__name__)
        return None


__all__ = ["DATABASE_READ_SECONDS", "DATABASE_SCRAPE_SECONDS", "SOURCES", "SourceReads"]
