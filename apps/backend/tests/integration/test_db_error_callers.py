# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code that decides by a database error still can, once its values are gone.

Real errors from both drivers: retries read the SQLSTATE, a 409 reads the
constraint, the pool reads whether the connection was lost, and Celery turns
the exception into JSON.
"""

from __future__ import annotations

import asyncio
import json
import select
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import asyncpg
import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from core.db import build_engine, build_sync_engine
from services.admin_user_service import _is_duplicate_email
from services.finding_exception_service import _violated_constraint
from services.finding_priority_store import is_deadlock
from services.posture_snapshot_service import _is_serialization_failure
from tests._db_required import migrate_to_head
from tests._helpers import make_user

pytestmark = pytest.mark.integration

_UPDATE = "UPDATE {t} SET n = n + 1 WHERE id = {id}"
_SNAPSHOT = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
_END_BACKEND = "SELECT pg_terminate_backend(:pid)"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def sync_engine() -> Iterator[Engine]:
    engine = build_sync_engine()
    yield engine
    engine.dispose()


@pytest.fixture
async def async_engine() -> AsyncIterator[AsyncEngine]:
    engine = build_engine()
    yield engine
    await engine.dispose()


@pytest.fixture
def table(sync_engine: Engine) -> Iterator[str]:
    """Two rows that two connections can both see."""
    name = f"db_error_{uuid.uuid4().hex[:12]}"
    with sync_engine.begin() as connection:
        connection.execute(text(f"CREATE TABLE {name} (id int PRIMARY KEY, n int)"))
        connection.execute(text(f"INSERT INTO {name} VALUES (1, 0), (2, 0)"))
    yield name
    with sync_engine.begin() as connection:
        connection.execute(text(f"DROP TABLE {name}"))


async def test_an_async_serialization_failure_is_recognised(
    async_engine: AsyncEngine, table: str
) -> None:
    async with async_engine.connect() as first, async_engine.connect() as second:
        await second.execute(text(_SNAPSHOT))
        await second.execute(text(f"SELECT n FROM {table}"))
        await first.execute(text(_UPDATE.format(t=table, id=1)))
        await first.commit()
        with pytest.raises(DBAPIError) as caught:
            await second.execute(text(_UPDATE.format(t=table, id=1)))
        assert _is_serialization_failure(caught.value)
        assert not is_deadlock(caught.value)
        # The retry: the same connection works after the rollback.
        await second.rollback()
        await second.execute(text(_UPDATE.format(t=table, id=1)))
        await second.commit()


def test_a_sync_serialization_failure_keeps_its_code(sync_engine: Engine, table: str) -> None:
    with sync_engine.connect() as first, sync_engine.connect() as second:
        second.execute(text(_SNAPSHOT))
        second.execute(text(f"SELECT n FROM {table}"))
        first.execute(text(_UPDATE.format(t=table, id=1)))
        first.commit()
        with pytest.raises(DBAPIError) as caught:
            second.execute(text(_UPDATE.format(t=table, id=1)))
        assert getattr(caught.value.orig, "pgcode", None) == "40001"
        second.rollback()
        second.execute(text(_UPDATE.format(t=table, id=1)))


@pytest.mark.parametrize("driver", ["asyncpg", "psycopg2"])
async def test_an_error_met_while_handling_another_leaves_that_one_alone(
    async_engine: AsyncEngine, sync_engine: Engine, driver: str
) -> None:
    """And neither driver leaves the value in a ``__context__`` of its own."""
    secret = f"value-{uuid.uuid4().hex}"
    statement, values = text("SELECT CAST(CAST(:v AS text) AS uuid)"), {"v": secret}
    with pytest.raises(DBAPIError) as caught:
        try:
            raise ValueError("the application's own reason")
        except ValueError:
            if driver == "asyncpg":
                async with async_engine.connect() as connection:
                    await connection.execute(statement, values)
            else:
                with sync_engine.connect() as sync_connection:
                    sync_connection.execute(statement, values)
    # The whole chain: a traceback leaves out a suppressed ``__context__``.
    seen: list[BaseException] = []
    left: list[BaseException | None] = [caught.value]
    while left:
        error = left.pop()
        if error is not None and error not in seen:
            seen.append(error)
            left += [error.__cause__, error.__context__]
    messages = [str(error) for error in seen]
    assert "the application's own reason" in messages
    assert not any(secret in message for message in messages)


async def test_a_deadlock_is_recognised(async_engine: AsyncEngine, table: str) -> None:
    async with async_engine.connect() as first, async_engine.connect() as second:
        await first.execute(text(_UPDATE.format(t=table, id=1)))
        await second.execute(text(_UPDATE.format(t=table, id=2)))

        async def _then(connection: object, row: int) -> None:
            await connection.execute(text(_UPDATE.format(t=table, id=row)))  # type: ignore[attr-defined]
            await connection.commit()  # type: ignore[attr-defined]

        results = await asyncio.wait_for(
            asyncio.gather(_then(first, 2), _then(second, 1), return_exceptions=True), 30
        )
    failures = [result for result in results if result is not None]
    assert len(failures) == 1
    assert is_deadlock(failures[0])
    # The message's first line only: DETAIL names processes and rows.
    assert "deadlock detected" in str(failures[0])
    assert "DETAIL" not in str(failures[0])


async def test_a_duplicate_address_is_recognised(async_engine: AsyncEngine) -> None:
    async with AsyncSession(async_engine, expire_on_commit=False) as session:
        user = await make_user(session)
        email = user.email
        copy = "INSERT INTO users (id, email, hashed_password) VALUES (:i, :e, 'x')"
        with pytest.raises(IntegrityError) as caught:
            await session.execute(text(copy), {"i": uuid.uuid4(), "e": email})
        await session.rollback()
    assert _is_duplicate_email(caught.value)
    assert "email" in (_violated_constraint(caught.value) or "")
    assert email not in str(caught.value)


async def _backend(connection: AsyncConnection) -> tuple[int, Any]:
    """The backend's pid and the driver's socket to it."""
    driver: Any = (await connection.get_raw_connection()).driver_connection
    pid = await connection.scalar(text("SELECT pg_backend_pid()"))
    return pid, driver._transport.get_extra_info("socket")


async def _end_backend(sync_engine: Engine, pid: int, socket: Any, turns: int) -> None:
    """End it, wait for the server's closing message, then run the loop ``turns`` times.

    The wait does not yield to the loop, so the driver has read nothing before.
    """
    with sync_engine.connect() as other:
        other.execute(text(_END_BACKEND), {"pid": pid})
    assert select.select([socket], [], [], 30)[0]
    for _ in range(turns):
        await asyncio.sleep(0)


#: Turns of the event loop between the server's closing message and the next
#: statement. The driver reads the message in one turn and the closed socket in
#: a later one, so these cover before, between and after.
_TURNS = range(7)


async def test_a_lost_async_connection_is_recognised(
    async_engine: AsyncEngine, sync_engine: Engine
) -> None:
    causes = set()
    for turns in _TURNS:
        async with async_engine.connect() as lost:
            pid, socket = await _backend(lost)
            await _end_backend(sync_engine, pid, socket, turns)
            with pytest.raises(DBAPIError) as caught:
                await lost.execute(text("SELECT 1"))
            assert caught.value.connection_invalidated, turns
            assert lost.invalidated, turns
            assert caught.value.orig is not None
            causes.add(type(caught.value.orig.__cause__))
        async with async_engine.connect() as again:
            assert await again.scalar(text("SELECT pg_backend_pid()")) != pid
    # The moment between the two was among them.
    assert asyncpg.InternalClientError in causes


@pytest.mark.parametrize("turns", _TURNS)
async def test_a_pooled_connection_that_was_lost_is_replaced(
    async_engine: AsyncEngine, sync_engine: Engine, turns: int
) -> None:
    async with async_engine.connect() as connection:
        pid, socket = await _backend(connection)
    await _end_backend(sync_engine, pid, socket, turns)
    async with async_engine.connect() as again:
        assert await again.scalar(text("SELECT pg_backend_pid()")) != pid


def test_a_lost_sync_connection_is_recognised(sync_engine: Engine) -> None:
    with sync_engine.connect() as lost, sync_engine.connect() as other:
        pid = lost.scalar(text("SELECT pg_backend_pid()"))
        other.execute(text(_END_BACKEND), {"pid": pid})
        with pytest.raises(DBAPIError) as caught:
            lost.execute(text("SELECT 1"))
        assert caught.value.connection_invalidated
        assert lost.invalidated
    with sync_engine.connect() as again:
        assert again.scalar(text("SELECT pg_backend_pid()")) != pid


def test_celery_stores_the_error_without_the_value(sync_engine: Engine, table: str) -> None:
    from celery.backends.base import Backend

    from tasks.celery_app import celery_app

    secret = f"value-{uuid.uuid4().hex}"
    with sync_engine.connect() as connection:
        connection.execute(text("CREATE TEMP TABLE s (a text UNIQUE)"))
        connection.execute(text("INSERT INTO s VALUES (:a)"), {"a": secret})
        with pytest.raises(IntegrityError) as caught:
            connection.execute(text("INSERT INTO s VALUES (:a)"), {"a": secret})

    assert celery_app.conf.result_serializer == "json"
    backend = Backend(app=celery_app, serializer="json")
    stored = json.dumps(backend.prepare_exception(caught.value))
    assert "IntegrityError" in stored
    assert "s_a_key" in stored
    assert secret not in stored
    restored = backend.exception_to_python(json.loads(stored))
    assert isinstance(restored, Exception)
    assert "s_a_key" in str(restored)
