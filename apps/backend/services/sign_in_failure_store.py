# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Saves the failed sign-ins a process counted, every fifteen seconds.

One save is one transaction (:func:`save`), in this order:

1. An advisory lock, so that the processes of an installation save one after
   the other.
2. The totals and the client addresses.
3. The accounts, looked up by email and locked ``FOR KEY SHARE``. This comes
   late because sign-ins, password changes and anonymisation lock the same
   rows, and waits at most :data:`LOCK_MILLISECONDS`. The email condition is on
   the locked row itself: when an account is anonymised while this waits,
   PostgreSQL checks the condition again on the new row, and the account is
   not found.
4. The rows of those accounts.

An email that belongs to no account adds to the hour's ``unknown`` count. It
is not stored and not logged: people type passwords into that field.

An hour keeps the rows with the most attempts: :data:`OPEN_HOUR_ROWS` per kind
while it runs, :data:`ENDED_HOUR_ROWS` afterwards. The higher number lets an
address that fails a few times in every save add up instead of being removed
each time.

:class:`FailureSaver` is the task the application runs. A save that fails puts
its counts back for the next one. When the answer to a COMMIT is lost, the
counts are saved again and count twice; telling the two apart would need a
record of every save. A process that is killed loses what it counted since its
last save.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, Final

import structlog
from sqlalchemy import Table, delete, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.security import normalize_email
from core.sign_in_failures import OUTCOMES, Batch, Counts, SignInFailures, hour_of
from core.sqlstate import sqlstate_of
from models.sign_in_failure import SignInFailureCount
from services.bounded_reads import bounded_write

log = structlog.get_logger("auth.sign_in_failures")

SAVE_SECONDS: Final = 15.0
#: How long the server gets for a statement of a save. ``bounded_write`` gives
#: up on the whole save a second later, also on a server that says nothing.
SAVE_LIMIT_SECONDS: Final = 4.0
LOCK_MILLISECONDS: Final = 1_000
#: A save that is asked for because the counts fill up starts no sooner than this
#: after the start of the one before it.
WAKE_SECONDS: Final = 3.0
#: At shutdown: for the save that runs and a last one together, and then for
#: closing the connection of one that had to be cancelled.
CLOSE_SECONDS: Final = 3.0
CANCEL_SECONDS: Final = 2.0

OPEN_HOUR_ROWS: Final = 2_000
ENDED_HOUR_ROWS: Final = 500
RETENTION_DAYS: Final = 90
#: How far back a process that starts looks for an hour the last one left
#: unreduced. The daily retention looks at all of them.
SETTLE_AT_START: Final = timedelta(days=7)

#: ``pg_advisory_xact_lock`` key, an arbitrary constant.
_LOCK_KEY: Final = 0x5349_4746

_TABLE: Final[Table] = SignInFailureCount.__table__  # type: ignore[assignment]
_COUNT_COLUMNS: Final = tuple(f"{outcome}_count" for outcome in OUTCOMES)
_ADDED: Final = (*_COUNT_COLUMNS, "unknown_account_count", "unresolved_account_count")

_insert = insert(_TABLE)
_ADD = _insert.on_conflict_do_update(
    constraint="uq_sign_in_failure_counts_bucket",
    set_={name: _TABLE.c[name] + _insert.excluded[name] for name in _ADDED},
)

# ``id`` is random, so rows with equal counts are kept in no order of arrival.
# A row that is locked is being deleted with its account: it is skipped, since
# waiting for it while holding rows the other side wants would be a deadlock.
_TRIM = text(
    """
    DELETE FROM sign_in_failure_counts WHERE id IN (
        SELECT id FROM sign_in_failure_counts WHERE id = ANY (ARRAY(
            SELECT id FROM (
                SELECT id, row_number() OVER (
                    PARTITION BY bucket_start, kind
                    ORDER BY wrong_password_count + wrong_code_count
                        + account_paused_count + rate_limited_count DESC, id
                ) AS place
                FROM sign_in_failure_counts
                WHERE kind = ANY (CAST(:kinds AS text[]))
                  AND bucket_start = ANY (CAST(:hours AS timestamptz[]))
            ) AS ranked
            WHERE place > :keep
        ))
        FOR UPDATE SKIP LOCKED
    )
    """
)
#: Hours that have ended and still have more rows than they keep.
_UNSETTLED = text(
    "SELECT DISTINCT bucket_start FROM ("
    " SELECT bucket_start FROM sign_in_failure_counts"
    " WHERE kind <> 'total' AND bucket_start < :hour AND bucket_start >= :since"
    " GROUP BY bucket_start, kind HAVING count(*) > :keep) AS over"
)
_ACCOUNTS = text(
    "SELECT id, email FROM users"
    " WHERE email = ANY (CAST(CAST(:emails AS text[]) AS citext[]))"
    " ORDER BY id FOR KEY SHARE"
)
_LOCK_LIMIT = text("SELECT set_config('lock_timeout', :milliseconds, true)")


def _row(hour: datetime, kind: str, counts: Counts, **more: Any) -> dict[str, Any]:
    return {
        "bucket_start": hour,
        "kind": kind,
        "address": None,
        "user_id": None,
        **dict(zip(_COUNT_COLUMNS, counts, strict=True)),
        "unknown_account_count": 0,
        "unresolved_account_count": 0,
        **more,
    }


async def _add(session: AsyncSession, rows: list[dict[str, Any]]) -> None:
    if rows:
        await session.execute(_ADD, rows)


async def _trim(
    session: AsyncSession, kinds: list[str], hours: Iterable[datetime], *, now: datetime
) -> None:
    this_hour = hour_of(now)
    wanted = sorted(set(hours))
    for keep, chosen in (
        (ENDED_HOUR_ROWS, [hour for hour in wanted if hour < this_hour]),
        (OPEN_HOUR_ROWS, [hour for hour in wanted if hour >= this_hour]),
    ):
        if chosen:
            await session.execute(_TRIM, {"kinds": kinds, "hours": chosen, "keep": keep})


async def save(
    session: AsyncSession, batch: Batch, *, now: datetime, settle_since: datetime | None = None
) -> None:
    """Add ``batch`` to the table. The caller commits, or rolls all of it back.

    ``settle_since`` also reduces the hours from then on that have ended,
    whether or not the batch has anything for them.
    """
    await session.execute(_LOCK_LIMIT, {"milliseconds": str(LOCK_MILLISECONDS)})
    await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})

    hours = set(batch.totals)
    if settle_since is not None:
        hours.update(
            await session.scalars(
                _UNSETTLED,
                {"hour": hour_of(now), "since": settle_since, "keep": ENDED_HOUR_ROWS},
            )
        )

    await _add(
        session,
        [
            _row(hour, "total", counts, unresolved_account_count=batch.unresolved.get(hour, 0))
            for hour, counts in sorted(batch.totals.items())
        ],
    )
    await _add(
        session,
        [
            _row(hour, "address", counts, address=address)
            for (hour, address), counts in sorted(batch.addresses.counts.items())
        ],
    )
    await _trim(session, ["address"], hours, now=now)
    await _add_accounts(session, batch)
    await _trim(session, ["user"], hours, now=now)


def delete_old(session: Session, now: datetime) -> int:
    """Retention: reduce what is left of ended hours, delete the old ones.

    Commits. For the daily task, which uses a synchronous session.
    """
    cutoff = now - timedelta(days=RETENTION_DAYS)
    result = session.execute(delete(_TABLE).where(_TABLE.c.bucket_start < cutoff))
    hours = list(
        session.scalars(
            _UNSETTLED, {"hour": hour_of(now), "since": cutoff, "keep": ENDED_HOUR_ROWS}
        )
    )
    if hours:
        session.execute(
            _TRIM, {"kinds": ["address", "user"], "hours": hours, "keep": ENDED_HOUR_ROWS}
        )
    session.commit()
    return int(getattr(result, "rowcount", 0) or 0)


async def _add_accounts(session: AsyncSession, batch: Batch) -> None:
    emails = sorted({email for _hour, email in batch.accounts.counts})
    if not emails:
        return
    accounts: dict[str, uuid.UUID] = {
        normalize_email(email): user_id
        for user_id, email in await session.execute(_ACCOUNTS, {"emails": emails})
    }
    known: dict[tuple[datetime, uuid.UUID], Counts] = {}
    unknown: dict[datetime, int] = {}
    for (hour, email), counts in batch.accounts.counts.items():
        user_id = accounts.get(email)
        if user_id is None:
            unknown[hour] = unknown.get(hour, 0) + sum(counts)
        else:
            known[hour, user_id] = counts
    none = [0] * len(OUTCOMES)
    await _add(
        session,
        [
            _row(hour, "total", none, unknown_account_count=attempts)
            for hour, attempts in sorted(unknown.items())
        ],
    )
    await _add(
        session,
        [
            _row(hour, "user", counts, user_id=user_id)
            for (hour, user_id), counts in sorted(known.items())
        ],
    )


def _only_the_save_ended(exc: BaseException) -> bool:
    """A cancellation that came out of the save, not one of this task."""
    task = asyncio.current_task()
    return isinstance(exc, asyncio.CancelledError) and task is not None and not task.cancelling()


class FailureSaver:
    """The task that saves one process's counts until it is closed."""

    def __init__(self, failures: SignInFailures) -> None:
        self._failures = failures
        self._filling = asyncio.Event()
        self._closing = asyncio.Event()
        self._failed = False
        #: When the last save started, on the loop's clock.
        self._began: float | None = None
        #: The last failure that was logged, so that a long one is logged once.
        self._reported: str | None = None
        #: The hour whose predecessors this process has reduced.
        self._settled: datetime | None = None
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        loop = asyncio.get_running_loop()

        def wake() -> None:
            try:
                loop.call_soon_threadsafe(self._filling.set)
            except RuntimeError:
                pass  # The loop is closed, and with it this process's saves.

        self._failures.on_filling(wake)
        self._task = asyncio.create_task(self._run())

    async def _run(self) -> None:
        while not self._closing.is_set():
            await self._wait()
            if not self._closing.is_set():
                await self.save_now()
        await self.save_now()

    async def _wait(self) -> None:
        """Until the next save is due, counts are filling up, or it closes.

        After a failure only the clock counts. The counts that were put back
        are as many as before, and would ask for the next save at once.
        """
        signals = [self._closing] if self._failed else [self._closing, self._filling]
        await self._first(signals, SAVE_SECONDS)
        if self._filling.is_set() and not self._failed and self._began is not None:
            early = self._began + WAKE_SECONDS - asyncio.get_running_loop().time()
            if early > 0:
                await self._first([self._closing], early)
        self._filling.clear()

    @staticmethod
    async def _first(signals: list[asyncio.Event], seconds: float) -> None:
        waiting = [asyncio.create_task(signal.wait()) for signal in signals]
        try:
            await asyncio.wait(waiting, timeout=seconds, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in waiting:
                task.cancel()

    async def save_now(self) -> bool:
        """Save what was counted so far. Never raises for a failed save."""
        self._began = asyncio.get_running_loop().time()
        now = datetime.now(UTC)
        dropped = self._failures.forget_unsaved(now)
        if dropped:
            log.error("sign_in_failures_dropped", attempts=dropped)

        this_hour = hour_of(now)
        settle_since = None
        if self._settled is None:
            settle_since = now - SETTLE_AT_START
        elif self._settled < this_hour:
            settle_since = self._settled

        batch = self._failures.take()
        if not batch and settle_since is None:
            return True
        try:
            # Over a connection of its own: a save on a pooled one that hangs
            # could not be ended, and would hold up the shutdown.
            await bounded_write(
                partial(save, batch=batch, now=now, settle_since=settle_since),
                seconds=SAVE_LIMIT_SECONDS,
            )
        except BaseException as exc:
            self._failures.put_back(batch)
            self._failed = True
            if not isinstance(exc, Exception) and not _only_the_save_ended(exc):
                raise
            self._report(exc)
            return False
        self._failed = False
        self._settled = this_hour
        if self._reported is not None:
            self._reported = None
            log.info("sign_in_failures_saved_again")
        return True

    def _report(self, exc: BaseException) -> None:
        # The type and PostgreSQL's code only: the message of a database error
        # quotes the statement's values, and those are email addresses.
        kind = type(exc).__name__
        code = sqlstate_of(exc)
        if self._reported != f"{kind} {code}":
            self._reported = f"{kind} {code}"
            log.error("sign_in_failures_not_saved", error_type=kind, sqlstate=code)

    async def close(self) -> None:
        """Finish the save that runs, save once more, and stop. Never raises."""
        self._failures.on_filling(None)
        self._closing.set()
        task = self._task
        if task is None:
            return
        _, unfinished = await asyncio.wait({task}, timeout=CLOSE_SECONDS)
        if unfinished:
            task.cancel()
            await asyncio.wait({task}, timeout=CANCEL_SECONDS)
            log.warning("sign_in_failures_left_at_shutdown")
        elif not task.cancelled() and (error := task.exception()) is not None:
            log.error("sign_in_failure_saver_failed", error_type=type(error).__name__)


__all__ = [
    "CANCEL_SECONDS",
    "CLOSE_SECONDS",
    "ENDED_HOUR_ROWS",
    "OPEN_HOUR_ROWS",
    "RETENTION_DAYS",
    "SAVE_SECONDS",
    "WAKE_SECONDS",
    "FailureSaver",
    "delete_old",
    "save",
]
