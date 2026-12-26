# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Public password reset requests, handled after the answer has gone out.

``POST /auth/forgot-password`` gives every request the same answer, and gives
it before the address is looked up. Everything else happens here, in a task of
the event loop with a database session of its own.

A task and not FastAPI's ``BackgroundTasks``: those run inside the request, so
its logged duration would include them, and there would be no limit on how many
run at a time.

Three limits keep this work from getting in the way of other requests:

* ``_RUNNING`` requests are handled at a time. Each holds one database
  connection at most, and none while the email is being queued.
* Queuing the email runs in threads of its own, so a slow broker does not use
  up the threads that password checks run in.
* ``_WAITING`` requests are kept. A request beyond that is dropped with a log
  line, before its address is looked at. The person can ask again.

At shutdown the requests already being handled get ``_SHUTDOWN_SECONDS`` to
finish, which is longer than queuing an email can take. The ones still waiting
are dropped and counted in the log.
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.db import _ensure_state
from services.password_reset_service import request_password_reset

log = structlog.get_logger("auth.password_reset")

_RUNNING = 4
_WAITING = 200
_SHUTDOWN_SECONDS = 10.0


class ResetRequests:
    """The requests one process is handling."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory
        self._slots = asyncio.Semaphore(_RUNNING)
        self._threads = ThreadPoolExecutor(_RUNNING, thread_name_prefix="reset-mail")
        # The loop keeps only a weak reference to a task.
        self._tasks: set[asyncio.Task[None]] = set()
        self._closing = False
        self._dropped = 0

    def submit(self, email: str) -> None:
        """Take a request. Never raises and never waits."""
        if self._closing or len(self._tasks) >= _RUNNING + _WAITING:
            log.warning("password_reset_request_dropped", pending=len(self._tasks))
            return
        # The task copies the context, so its log lines and audit rows carry
        # the request id, address and user agent of this request.
        task = asyncio.create_task(self._handle(email))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _handle(self, email: str) -> None:
        try:
            async with self._slots:
                if self._closing:
                    self._dropped += 1
                    return
                async with self._session_factory() as session:
                    await request_password_reset(
                        session, email=email, run_in_thread=self._run_in_thread
                    )
        except Exception as exc:  # noqa: BLE001 (nobody is waiting for this)
            # The type only: a database error quotes the statement's values.
            log.error("password_reset_request_failed", error_type=type(exc).__name__)

    async def _run_in_thread(self, func: Callable[..., None], /, **kwargs: Any) -> None:
        context = contextvars.copy_context()
        await asyncio.get_running_loop().run_in_executor(
            self._threads, lambda: context.run(func, **kwargs)
        )

    async def settle(self) -> None:
        """Wait until every request taken so far has been handled."""
        while self._tasks:
            await asyncio.wait(set(self._tasks))

    async def close(self) -> None:
        """Finish what is being handled and drop what is waiting."""
        self._closing = True
        unfinished: set[asyncio.Task[None]] = set()
        if self._tasks:
            _, unfinished = await asyncio.wait(set(self._tasks), timeout=_SHUTDOWN_SECONDS)
        for task in unfinished:
            task.cancel()
        if unfinished:
            await asyncio.wait(unfinished)
        if unfinished or self._dropped:
            log.warning(
                "password_reset_requests_left_at_shutdown",
                dropped=self._dropped,
                unfinished=len(unfinished),
            )
        self._threads.shutdown(wait=False)


def reset_requests(app: Any) -> ResetRequests:
    """The app's :class:`ResetRequests`, made on first use."""
    current: ResetRequests | None = getattr(app.state, "reset_requests", None)
    if current is None:
        current = app.state.reset_requests = ResetRequests(_ensure_state(app))
    return current


async def close_reset_requests(app: Any) -> None:
    """Close the app's :class:`ResetRequests`, if it was ever used."""
    current: ResetRequests | None = getattr(app.state, "reset_requests", None)
    if current is not None:
        await current.close()
        del app.state.reset_requests


__all__ = ["ResetRequests", "close_reset_requests", "reset_requests"]
