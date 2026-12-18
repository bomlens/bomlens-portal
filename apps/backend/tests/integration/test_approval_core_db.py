# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
""":func:`services.approval_core.lock_request` against PostgreSQL, on its own.

In the approval queue the request row lock is never the only lock: the
subject's judgment lock and its row lock are taken first, so two decisions
on the same request already wait for each other there. Removing ``FOR
UPDATE`` from the core left every queue test green (unit 4-01 mutation run).
A change request (unit 4-03) may have no subject row to lock, and then this
lock is the one that keeps two deciders apart. These tests hold it alone,
on a table with no other lock in the way (``users``: the function does not
care what the row is).
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from models import User
from services import approval_core
from tests._db_required import migrate_to_head
from tests._helpers import make_user

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    yield engine
    await engine.dispose()


@pytest.fixture
def factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def _user(factory: async_sessionmaker[AsyncSession]) -> User:
    async with factory() as session:
        user = await make_user(session)
        await session.commit()
        return user


async def test_a_second_decider_waits_for_the_first(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    user = await _user(factory)
    async with factory() as first, factory() as second:
        locked = await approval_core.lock_request(first, User, user.id)
        assert locked.id == user.id
        with pytest.raises(DBAPIError) as caught:
            await second.execute(
                select(User.id).where(User.id == user.id).with_for_update(nowait=True)
            )
        # The refusal is the lock, not some other failure, and the paths
        # answer it as busy.
        assert approval_core.is_lock_busy(caught.value), caught.value
        await second.rollback()
        await first.rollback()

    # Released with the transaction: the next decider gets it.
    async with factory() as third:
        await third.execute(select(User.id).where(User.id == user.id).with_for_update(nowait=True))
        await third.rollback()


async def test_the_locked_read_sees_what_changed_since_the_session_read_it(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    """A decider that read the request before the lock must not decide on that
    copy: the state it checks is the one committed when the lock was taken."""
    user = await _user(factory)
    async with factory() as decider:
        before = (await decider.execute(select(User).where(User.id == user.id))).scalar_one()
        assert before.full_name == user.full_name
        async with factory() as other:
            await other.execute(
                update(User).where(User.id == user.id).values(full_name="changed meanwhile")
            )
            await other.commit()
        locked = await approval_core.lock_request(decider, User, user.id)
        assert locked is before  # the same identity, refreshed in place
        assert locked.full_name == "changed meanwhile"
        await decider.rollback()
