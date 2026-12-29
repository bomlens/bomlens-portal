# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shared by the tests of the failed sign-in counts."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.sign_in_failures import SignInFailures, hour_of
from services.sign_in_failure_store import save

Factory = async_sessionmaker[AsyncSession]

ROWS = sa.text(
    "SELECT kind, bucket_start, abbrev(address) AS address, user_id, wrong_password_count,"
    " wrong_code_count, account_paused_count, rate_limited_count, unknown_account_count,"
    " unresolved_account_count FROM sign_in_failure_counts ORDER BY bucket_start, kind, address"
)


async def rows(factory: Factory, kind: str | None = None) -> list[Any]:
    async with factory() as session:
        found = (await session.execute(ROWS)).all()
    return [row for row in found if kind is None or row.kind == kind]


def outcomes(row: Any) -> tuple[int, int, int, int]:
    """wrong_password, wrong_code, account_paused, rate_limited."""
    return (
        row.wrong_password_count,
        row.wrong_code_count,
        row.account_paused_count,
        row.rate_limited_count,
    )


async def clear_rows(factory: Factory) -> None:
    async with factory() as session:
        await session.execute(sa.text("DELETE FROM sign_in_failure_counts"))
        await session.commit()


async def add_user(factory: Factory, email: str, user_id: uuid.UUID | None = None) -> uuid.UUID:
    user_id = user_id or uuid.uuid4()
    async with factory() as session:
        await session.execute(
            sa.text("INSERT INTO users (id, email, hashed_password) VALUES (:id, :email, 'x')"),
            {"id": user_id, "email": email},
        )
        await session.commit()
    return user_id


async def save_all(factory: Factory, failures: SignInFailures, now: datetime | None = None) -> None:
    """One save that has to succeed."""
    async with factory() as session:
        await save(session, failures.take(), now=now or datetime.now(UTC))
        await session.commit()


def this_hour() -> datetime:
    return hour_of(datetime.now(UTC))
