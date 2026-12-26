# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A reset link names its own row, and using one costs one comparison.

Also here: no hash is computed while the user's row is locked, and that lock
lets rows that refer to the user be written.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import timedelta
from typing import Any

import bcrypt
import pytest
import structlog
from httpx import AsyncClient, Response
from sqlalchemy import func, select, text, update

from models import AuditLog, PasswordResetToken, User
from services.password_reset_requests import reset_requests
from services.password_reset_service import new_reset_link
from tests._helpers import strong_password
from tests.integration.admin.test_admin_users_api import _bearer_for
from tests.integration.test_password_reset_requests import (
    _Broker,
    _consume,
    _environment,
    _links,
    _migrate_once,
    _person,
    _post,
    _tokens,
    _whole,
    broker,
    client,
    factory,
)

__all__ = ["_environment", "_migrate_once", "broker", "client", "factory"]

pytestmark = pytest.mark.integration

LOCKED = "SELECT id FROM users WHERE id = :id FOR UPDATE"
REFERRED_TO = "SELECT id FROM users WHERE id = :id FOR KEY SHARE"


class _Hashes:
    """Every bcrypt call: what was hashed, and the thread it ran in."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.compared: list[bytes] = []
        self.made: list[bytes] = []
        self.threads: set[int] = set()
        checkpw, hashpw = bcrypt.checkpw, bcrypt.hashpw

        def _checkpw(secret: bytes, hashed: bytes) -> bool:
            assert hashed.startswith(b"$2b$12$")
            result = checkpw(secret, hashed)
            self.threads.add(threading.get_ident())
            self.compared.append(secret)
            return result

        def _hashpw(secret: bytes, salt: bytes) -> bytes:
            result = hashpw(secret, salt)
            self.threads.add(threading.get_ident())
            self.made.append(secret)
            return result

        monkeypatch.setattr(bcrypt, "checkpw", _checkpw)
        monkeypatch.setattr(bcrypt, "hashpw", _hashpw)

    def clear(self) -> None:
        for seen in (self.compared, self.made, self.threads):
            seen.clear()  # type: ignore[attr-defined]


@pytest.fixture
def hashes(monkeypatch: pytest.MonkeyPatch) -> _Hashes:
    return _Hashes(monkeypatch)


async def _use(client: AsyncClient, token: str) -> Response:
    return await client.post(
        "/auth/reset-password", json={"token": token, "new_password": strong_password()}
    )


async def _mark(factory: Any, token: str, **values: Any) -> str:
    async with factory() as session:
        await session.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.id == uuid.UUID(hex=token[:32]))
            .values(**values)
        )
        await session.commit()
    return token


async def _end_every_link(factory: Any) -> None:
    async with factory() as session:
        await session.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.invalidated_at.is_(None))
            .values(invalidated_at=func.now())
            .execution_options(synchronize_session=False)
        )
        await session.commit()


# ---------------------------------------------------------------------------
# One comparison
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("live", [0, 1, 3])
async def test_every_refused_link_costs_one_comparison_and_gets_one_answer(
    client: AsyncClient, factory: Any, hashes: _Hashes, live: int
) -> None:
    person = await _person(factory)
    used, invalidated, expired = await _links(factory, person, 3)
    refused = {
        "used": await _mark(factory, used, used_at=func.now()),
        "invalidated": await _mark(factory, invalidated, invalidated_at=func.now()),
        "expired": await _mark(factory, expired, expires_at=func.now() - timedelta(seconds=1)),
        "no such row": (await new_reset_link()).token,
        "without an id": (await new_reset_link()).secret,
        "without a secret": uuid.uuid4().hex,
        "id in capitals": "ABCDEF" + (await new_reset_link()).token[6:],
        "longest accepted": "a" * 256,
        "null byte": uuid.uuid4().hex + "." + "\x00" * 43,
        "not ASCII": "é" * 76,
    }
    await _end_every_link(factory)
    links = await _links(factory, person, live)
    if links:
        refused["wrong secret"] = links[0][:33] + (await new_reset_link()).secret
        refused["one letter off"] = links[0][:-1] + ("A" if links[0][-1] != "A" else "B")
        refused["longer than its own"] = links[0] + "A"

    hashes.clear()
    answers, counts = {}, {}
    for case, token in refused.items():
        hashes.compared.clear()
        answers[case] = _whole(await _use(client, token))
        counts[case] = len(hashes.compared)

    assert counts == dict.fromkeys(refused, 1)
    assert answers["expired"][0] == 422
    assert answers == dict.fromkeys(refused, answers["expired"])
    assert threading.get_ident() not in hashes.threads

    # None of that used up the links there were.
    hashes.compared.clear()
    if links:
        assert (await _use(client, links[-1])).status_code == 204
        assert [secret.decode() for secret in hashes.compared] == [links[-1][33:]]


async def test_another_rows_id_does_not_go_with_this_secret(
    client: AsyncClient, factory: Any
) -> None:
    person, somebody = await _person(factory), await _person(factory)
    [mine], [theirs] = await _links(factory, person, 1), await _links(factory, somebody, 1)

    assert await _consume(client, theirs[:33] + mine[33:]) == 422
    assert await _consume(client, mine[:33] + theirs[33:]) == 422
    assert await _consume(client, mine) == 204
    assert await _consume(client, theirs) == 204


async def test_one_link_used_twice_at_once_changes_the_password_once(
    client: AsyncClient, factory: Any
) -> None:
    [link] = await _links(factory, await _person(factory), 1)
    assert sorted(await asyncio.gather(_consume(client, link), _consume(client, link))) == [
        204,
        422,
    ]


async def test_the_secret_is_only_in_the_email(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    with structlog.testing.capture_logs() as logs:
        await _post(client, person.email)
        await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]
        token = broker.token()
        token_id, secret = token.split(".")
        answers = [
            await _use(client, token_id + "." + secret[::-1]),
            await client.post("/auth/reset-password", json={"token": token, "new_password": "x"}),
            await client.post(
                "/auth/reset-password",
                json={"token": token * 4, "new_password": strong_password()},
            ),
            await _use(client, token),
        ]
    assert [answer.status_code for answer in answers] == [422, 422, 422, 204]
    async with factory() as session:
        stmt = select(AuditLog.diff).where(AuditLog.target_id == str(uuid.UUID(hex=token_id)))
        audited = list((await session.execute(stmt)).scalars())
    assert len(audited) == 2
    seen = str(logs) + str(audited) + "".join(answer.text for answer in answers)
    assert str(uuid.UUID(hex=token_id)) in seen
    assert secret not in seen and secret[::-1] not in seen


# ---------------------------------------------------------------------------
# The lock
# ---------------------------------------------------------------------------


@pytest.fixture
async def ask(client: AsyncClient, broker: _Broker, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The two ways to ask for a link. Each returns once it was handled."""
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1")

    async def _public(person: User, _admin: User) -> None:
        await _post(client, person.email)
        await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]

    async def _administrator(person: User, admin: User) -> None:
        response = await client.post(
            f"/v1/admin/users/{person.id}/password-reset", headers=_bearer_for(admin)
        )
        assert response.status_code == 204, response.text

    return {"public": _public, "administrator": _administrator}


@pytest.fixture
async def running() -> AsyncIterator[Callable[[Awaitable[Any]], asyncio.Future[Any]]]:
    """Start something that a failing test must not leave behind."""
    started: list[asyncio.Future[Any]] = []

    def _start(work: Awaitable[Any]) -> asyncio.Future[Any]:
        started.append(asyncio.ensure_future(work))
        return started[-1]

    yield _start
    for task in started:
        if not task.done():
            task.cancel()
    await asyncio.gather(*started, return_exceptions=True)


@pytest.mark.parametrize("way", ["public", "administrator"])
async def test_the_token_is_hashed_before_the_user_is_locked(
    factory: Any, broker: _Broker, hashes: _Hashes, ask: Any, running: Any, way: str
) -> None:
    person, admin = await _person(factory), await _person(factory, is_superuser=True)
    hashes.clear()
    async with factory() as other:
        await other.execute(text(LOCKED), {"id": person.id})
        asking = running(ask[way](person, admin))
        async with asyncio.timeout(10):
            while not hashes.made:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)
        # The hash is done, and the request is waiting for the lock.
        assert not asking.done() and broker.calls == []
    await asyncio.wait_for(asking, 10)
    [secret] = hashes.made
    assert broker.token().partition(".")[2] == secret.decode()
    assert threading.get_ident() not in hashes.threads


@pytest.mark.parametrize("way", ["public", "administrator"])
async def test_a_row_that_refers_to_the_user_does_not_block_a_link(
    factory: Any, broker: _Broker, ask: Any, way: str
) -> None:
    person, admin = await _person(factory), await _person(factory, is_superuser=True)
    async with factory() as other:
        await other.execute(text(REFERRED_TO), {"id": person.id})
        await asyncio.wait_for(ask[way](person, admin), 10)
    assert len(broker.calls) == 1


async def test_a_row_that_refers_to_the_user_does_not_block_using_a_link(
    client: AsyncClient, factory: Any
) -> None:
    person = await _person(factory)
    [link] = await _links(factory, person, 1)
    async with factory() as other:
        await other.execute(text(REFERRED_TO), {"id": person.id})
        assert await asyncio.wait_for(_consume(client, link), 10) == 204


async def test_administrators_can_send_links_to_themselves_and_each_other(
    client: AsyncClient, factory: Any, broker: _Broker, ask: Any
) -> None:
    one, two = [await _person(factory, is_superuser=True) for _ in range(2)]
    await asyncio.wait_for(ask["administrator"](one, one), 20)
    assert await _consume(client, broker.token()) == 204

    # A changed password ends the sessions, so these two sign in afresh.
    three, four = [await _person(factory, is_superuser=True) for _ in range(2)]
    await asyncio.wait_for(
        asyncio.gather(ask["administrator"](three, four), ask["administrator"](four, three)), 20
    )
    assert len(broker.calls) == 3
    assert len(await _tokens(factory, two)) == 0


async def test_an_address_that_gets_no_link_costs_no_hash(
    client: AsyncClient, factory: Any, broker: _Broker, hashes: _Hashes
) -> None:
    accounts = [
        await _person(factory, is_active=False),
        await _person(factory, is_service_account=True),
    ]
    hashes.clear()
    for address in ("nobody@example.com", *(account.email for account in accounts)):
        await _post(client, address)
    await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]
    assert (hashes.made, hashes.compared, broker.calls) == ([], [], [])
