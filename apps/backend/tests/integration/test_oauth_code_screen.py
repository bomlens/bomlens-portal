# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where the callback sends an account that owes a second factor.

Every case goes through ``authorize`` and ``callback``, so ``redirect_after``
is checked and signed the way it is in a real sign-in.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from core.db import sync_session_scope
from core.security import TOKEN_TYPE_MFA_PENDING, decode_token
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

FIXTURE = Path(__file__).parents[1] / "fixtures" / "auth" / "provider_code_screen.json"
SPA = "http://localhost:5173"
SCA = {"PORTAL_PUBLIC_URL": "https://a.example/sca"}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def person(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncClient]:
    """A browser whose provider account signs in here and owes a code."""
    from main import app
    from models import User

    for key in (
        "DOMAIN",
        "PORTAL_PUBLIC_URL",
        "OAUTH_LOGIN_REDIRECT_DEFAULT",
        "OAUTH_LOGIN_REDIRECT_FAILURE",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GITHUB_CLIENT_ID", "an-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "a-secret")
    monkeypatch.setenv("AUTH_AUTO_REGISTER", "true")

    number = uuid.uuid4().int % 10**9
    email = f"p{number}@example.com"

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "example"})
        if request.url.path.endswith("/emails"):
            return httpx.Response(200, json=[{"email": email, "primary": True, "verified": True}])
        return httpx.Response(200, json={"id": number, "email": email, "name": "Example"})

    real = httpx.AsyncClient.__init__

    def patched(self: Any, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("transport", httpx.MockTransport(answer))
        real(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", patched)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://a.example"
    ) as client:
        first = await _sign_in(client, "/")
        assert "refresh_token" in first.cookies, first.headers
        with sync_session_scope() as session:
            session.execute(
                update(User)
                .where(User.email == email)
                .values(mfa_enabled=True, mfa_secret_encrypted="not-read-here")
            )
            session.commit()
        client.cookies.clear()
        yield client


async def _sign_in(client: AsyncClient, page: str | None) -> httpx.Response:
    started = await client.get(
        "/auth/oauth/github/authorize",
        params={} if page is None else {"redirect_after": page},
    )
    assert started.status_code == 302, started.text
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    return await client.get(
        "/auth/oauth/github/callback", params={"code": "a-code", "state": state}
    )


def _without_token(response: httpx.Response) -> str:
    """The ``Location``, with the token checked and replaced by a name."""
    assert response.status_code == 302, response.text
    assert "refresh_token" not in response.cookies
    address, token = response.headers["location"].split("#mfa_token=")
    decode_token(token, expected_type=TOKEN_TYPE_MFA_PENDING)
    return f"{address}#mfa_token={{token}}"


@pytest.mark.parametrize(
    ("env", "page", "login", "carried"),
    [
        # Development: the front end is on another port than this API.
        ({}, None, f"{SPA}/login", "/"),
        ({}, "/", f"{SPA}/login", "/"),
        ({}, "/projects", f"{SPA}/login", "/projects"),
        ({}, "/projects?tab=a&q=b%20c", f"{SPA}/login", "/projects?tab=a&q=b%20c"),
        ({}, "/projects#notes", f"{SPA}/login", "/projects#notes"),
        ({}, "/projects?a=1#n&redirect_after=/x", f"{SPA}/login",
         "/projects?a=1#n&redirect_after=/x"),
        # The setting's own page is where a sign-in without one goes.
        ({"OAUTH_LOGIN_REDIRECT_DEFAULT": f"{SPA}/dashboard"}, None, f"{SPA}/login",
         "/dashboard"),
        ({"OAUTH_LOGIN_REDIRECT_DEFAULT": f"{SPA}/dashboard?a=1#n"}, "/scans",
         f"{SPA}/login", "/scans"),
        ({"OAUTH_LOGIN_REDIRECT_DEFAULT": f"{SPA}/dashboard?a=1#n"}, None,
         f"{SPA}/login", "/dashboard?a=1#n"),
        # Served under a path: the front end names its pages without it.
        (SCA, None, "https://a.example/sca/login", "/"),
        (SCA, "/projects", "https://a.example/sca/login", "/projects"),
        (SCA, "/scans", "https://a.example/sca/login", "/scans"),
        (SCA, "https://a.example/sca/projects?a=1", "https://a.example/sca/login",
         "/projects?a=1"),
        (SCA, "https://a.example/scans", "https://a.example/sca/login", "/scans"),
        ({**SCA, "OAUTH_LOGIN_REDIRECT_DEFAULT": "https://a.example/sca/home"}, None,
         "https://a.example/sca/login", "/home"),
        # A front end built to know the path gets back the name it sent.
        (SCA, "/sca/projects", "https://a.example/sca/login", "/sca/projects"),
        # A front end on a host of its own.
        ({**SCA, "OAUTH_LOGIN_REDIRECT_DEFAULT": "https://b.example/home"}, "/projects",
         "https://b.example/login", "/projects"),
        # Not an address: the page beside this API.
        ({"OAUTH_LOGIN_REDIRECT_DEFAULT": "/home"}, None, "/login", "/home"),
        # Refused, so the default.
        ({}, "https://evil.example/x", f"{SPA}/login", "/"),
        ({}, "//evil.example/x", f"{SPA}/login", "/"),
        ({}, "/\\evil.example/x", f"{SPA}/login", "/"),
        ({}, "javascript:alert(1)", f"{SPA}/login", "/"),
        # The front end's own address, but another host behind it.
        ({}, f"{SPA}//evil.example/x", f"{SPA}/login", "/"),
        (SCA, "https://a.example/sca//evil.example/x", "https://a.example/sca/login", "/"),
    ],
)
async def test_an_account_that_owes_a_code_goes_to_the_sign_in_page(
    env: dict[str, str],
    page: str | None,
    login: str,
    carried: str,
    person: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    location = _without_token(await _sign_in(person, page))

    address, fragment = location.split("#", 1)
    assert fragment == "mfa_token={token}"
    assert address.split("?")[0] == login
    # One parameter: nothing of the page's own query leaks out of it.
    assert parse_qs(urlsplit(address).query) == {"redirect_after": [carried]}


async def test_the_front_end_is_tested_from_the_address_sent_here(person: AsyncClient) -> None:
    contract = json.loads(FIXTURE.read_text())
    sent = _without_token(await _sign_in(person, contract["redirect_after"]))
    assert sent == contract["location"]
