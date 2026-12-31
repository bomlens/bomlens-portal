# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Two sign-ins of the same provider account at once, when it is new here.

Over HTTP, as two tabs would. The first is held with its rows written and not
committed until the second waits for them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from core.security import NO_PASSWORD
from models import OAuthIdentity, RefreshToken, User
from services import oauth_service
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def factory() -> AsyncIterator[Any]:
    from core.db import _ensure_state
    from main import app

    yield getattr(app.state, "session_factory", None) or _ensure_state(app)


@pytest.fixture
def email(monkeypatch: pytest.MonkeyPatch) -> str:
    """The address of a GitHub account nobody has signed in with."""
    monkeypatch.setenv("GITHUB_CLIENT_ID", "an-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "a-secret")
    number = uuid.uuid4().int % 10**9
    address = f"p{number}@example.com"

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "example"})
        if request.url.path.endswith("/emails"):
            return httpx.Response(
                200, json=[{"email": address, "primary": True, "verified": True}]
            )
        return httpx.Response(200, json={"id": number, "email": address, "name": "Example"})

    real = httpx.AsyncClient.__init__

    def patched(self: Any, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("transport", httpx.MockTransport(answer))
        real(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", patched)
    return address


async def _callback() -> httpx.Response:
    """One tab: its own cookies, state and code."""
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="https://a.example") as browser:
        started = await browser.get("/auth/oauth/github/authorize")
        state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
        return await browser.get(
            "/auth/oauth/github/callback", params={"code": uuid.uuid4().hex, "state": state}
        )


async def _until_blocked_by(pid: int, factory: Any) -> None:
    query = text(
        "SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid))"
    )
    for _ in range(200):
        async with factory() as session:
            if await session.scalar(query, {"pid": pid}):
                return
        await asyncio.sleep(0.05)
    raise AssertionError("the second sign-in is not waiting for the first")


async def _second_while_first_is_held(
    factory: Any, monkeypatch: pytest.MonkeyPatch
) -> list[httpx.Response]:
    """Both answers, the first sign-in's first."""
    reached, release = asyncio.Event(), asyncio.Event()
    pid: list[int] = []
    finish: Callable[..., Awaitable[Any]] = oauth_service._issue_token_pair_in_session

    async def held(session: Any, **options: Any) -> Any:
        if not pid:
            pid.append(await session.scalar(text("SELECT pg_backend_pid()")))
            reached.set()
            await release.wait()
        return await finish(session, **options)

    monkeypatch.setattr(oauth_service, "_issue_token_pair_in_session", held)
    first = asyncio.create_task(_callback())
    await asyncio.wait_for(reached.wait(), 10)
    second = asyncio.create_task(_callback())
    await _until_blocked_by(pid[0], factory)
    release.set()
    return list(await asyncio.wait_for(asyncio.gather(first, second), 20))


def _user(email: str) -> User:
    return User(email=email, hashed_password=NO_PASSWORD, is_active=True, is_verified=True)


async def _expect_one_account(factory: Any, email: str, *, sessions: int) -> None:
    async with factory() as session:
        [user] = (await session.scalars(select(User).where(User.email == email))).all()
        [identity] = (
            await session.scalars(select(OAuthIdentity).where(OAuthIdentity.email == email))
        ).all()
        opened = (
            await session.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id))
        ).all()
    assert identity.user_id == user.id
    assert len(opened) == sessions


@pytest.mark.parametrize("has_account", [False, True], ids=["new", "address-known"])
async def test_both_sign_ins_open_a_session_of_one_account(
    factory: Any, email: str, monkeypatch: pytest.MonkeyPatch, has_account: bool
) -> None:
    if has_account:
        async with factory() as session:
            session.add(_user(email))
            await session.commit()

    answers = await _second_while_first_is_held(factory, monkeypatch)

    assert [a.status_code for a in answers] == [302, 302], answers[1].text
    assert all("refresh_token" in a.cookies for a in answers)
    await _expect_one_account(factory, email, sessions=2)


async def test_an_account_made_another_way_meanwhile_is_linked(factory: Any, email: str) -> None:
    async with factory() as other:
        other.add(_user(email))
        await other.flush()
        pid = await other.scalar(text("SELECT pg_backend_pid()"))
        signing_in = asyncio.create_task(_callback())
        await _until_blocked_by(pid, factory)
        await other.commit()
        answer = await asyncio.wait_for(signing_in, 20)

    assert answer.status_code == 302, answer.text
    assert "refresh_token" in answer.cookies
    await _expect_one_account(factory, email, sessions=1)
