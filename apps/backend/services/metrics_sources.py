# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reading for ``/metrics`` so that one stopped store does not stop the scrape.

A value that could not be read produces no sample. A zero or an empty result
would be read by a collector as "nothing is wrong", which is the one answer a
failed read must not give. Which reads failed is published in two series:

``bomlens_portal_metrics_source_up``
    the store is reachable and the values the alert rules on stopped work use
    were read.
``bomlens_portal_metrics_optional_read_up``
    the same for each other database read. A slow count over a large
    installation is not a database outage, and must not be reported as one.

The waiting limits are those of :mod:`services.bounded_reads`, shared with the
health page: the server ends a slow statement, this side gives up on a silent
one, and a pooled connection that hangs cannot hide a server that is back.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Final, Self, TypeVar

import redis as _redis
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from services.bounded_reads import DatabaseReads, blocking_read

log = structlog.get_logger("services.metrics")

#: The closed vocabulary of the ``source`` label.
SOURCES: Final = ("database", "redis", "disk")

#: The closed vocabulary of the ``read`` label.
OPTIONAL_READS: Final = (
    "projects",
    "scans",
    "open_findings",
    "approvals",
    "accounts",
    "task_run_outcomes",
    "task_run_durations",
    "scans_finished",
    "scan_stages",
    "scancode_skipped",
    "license_lookups",
    "verdict_pairs",
    "rematch",
    "scan_queue_wait",
    "sign_in_failures",
)

#: One database read may take this long, and all of them together this long.
#: Both sit under the ten seconds a Prometheus scrape waits by default.
DATABASE_READ_SECONDS = 5.0
DATABASE_SCRAPE_SECONDS = 8.0
#: Longer than the socket timeouts of any one Redis read add up to.
REDIS_READ_SECONDS = 5.0

T = TypeVar("T")


class SourceReads:
    """The reads of one scrape, and which of them failed."""

    def __init__(self) -> None:
        self._database = DatabaseReads(each=DATABASE_READ_SECONDS, total=DATABASE_SCRAPE_SECONDS)
        #: Whether the database answered at all (see :meth:`probe_database`).
        self.database_answers = True
        self.up = dict.fromkeys(SOURCES, True)
        #: The optional reads that were attempted, and whether each succeeded.
        self.optional_up: dict[str, bool] = {}

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._database.__aexit__(*exc)

    async def probe_database(self) -> bool:
        """Ask the database once. When it does not answer, skip its reads."""

        async def one(session: AsyncSession) -> int:
            return int((await session.execute(text("SELECT 1"))).scalar_one())

        self.database_answers = await self.database("probe", one) is not None
        return self.database_answers

    async def database(
        self, what: str, read: Callable[[AsyncSession], Awaitable[T]]
    ) -> T | None:
        """A read the source's health stands for. ``None`` when it failed."""
        found, value = await self._read(what, read)
        if not found:
            self.up["database"] = False
        return value

    async def optional(
        self, what: str, read: Callable[[AsyncSession], Awaitable[T]]
    ) -> T | None:
        """Any other read, reported on its own. ``what`` is in ``OPTIONAL_READS``.

        Not attempted, and not reported, while the database does not answer:
        ``source_up`` already says so.
        """
        if not self.database_answers:
            return None
        found, value = await self._read(what, read)
        self.optional_up[what] = found
        return value

    async def _read(
        self, what: str, read: Callable[[AsyncSession], Awaitable[T]]
    ) -> tuple[bool, T | None]:
        if not self.database_answers:
            return False, None
        try:
            return True, await self._database.read(read)
        except Exception as exc:  # noqa: BLE001 - one read must not stop the scrape
            log.warning("metrics_database_read_failed", read=what, error_type=type(exc).__name__)
            return False, None

    async def redis(self, what: str, read: Callable[[], T]) -> T | None:
        """``read``'s result, or ``None``. ``read`` blocks, brings its own
        socket timeouts and runs in a thread.

        A Redis error marks Redis as not answering and ends its reads for this
        scrape. Any other error (a value nobody here wrote) costs one sample.
        """
        if not self.up["redis"]:
            return None
        try:
            return await blocking_read(f"metrics.{what}", read, seconds=REDIS_READ_SECONDS)
        except (_redis.RedisError, OSError) as exc:
            # OSError covers TimeoutError, the thread's own limit.
            self.up["redis"] = False
            log.warning("metrics_redis_read_failed", read=what, error_type=type(exc).__name__)
        except Exception as exc:  # noqa: BLE001
            log.warning("metrics_redis_value_unreadable", read=what, error_type=type(exc).__name__)
        return None


__all__ = [
    "DATABASE_READ_SECONDS",
    "DATABASE_SCRAPE_SECONDS",
    "OPTIONAL_READS",
    "REDIS_READ_SECONDS",
    "SOURCES",
    "SourceReads",
]
