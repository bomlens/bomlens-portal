# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A sign-in through a provider ends in the browser that started it."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import uuid
from collections.abc import AsyncIterator, Callable
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from httpx import ASGITransport, AsyncClient, Response

from integrations.oauth import oidc

pytestmark = pytest.mark.integration

ISSUER = "https://login.example"


@pytest.fixture
async def browser(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Callable[[], AsyncClient]]:
    """Opens browsers, each with cookies of its own."""
    from main import app

    for name in ("GITHUB", "GOOGLE", "OIDC"):
        monkeypatch.setenv(f"{name}_CLIENT_ID", "an-id")
        monkeypatch.setenv(f"{name}_CLIENT_SECRET", "a-secret")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("AUTH_AUTO_REGISTER", "true")
    oidc.reset_discovery_cache()
    opened: list[AsyncClient] = []

    def open_one() -> AsyncClient:
        client = AsyncClient(transport=ASGITransport(app=app), base_url="https://portal.example")
        opened.append(client)
        return client

    yield open_one
    for client in opened:
        await client.aclose()
    oidc.reset_discovery_cache()


@pytest.fixture
def exchanged(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> list[dict[str, list[str]]]:
    """Stands in for the three providers; what each token request carried.

    The account a provider reports is named by the ``code``, so a test can tell
    whose sign-in was completed."""
    seen: list[dict[str, list[str]]] = []
    methods = getattr(request, "param", ["plain", "S256"])

    def answer(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/openid-configuration"):
            document: dict[str, Any] = {
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "userinfo_endpoint": f"{ISSUER}/userinfo",
            }
            if methods is not None:
                document["code_challenge_methods_supported"] = methods
            return httpx.Response(200, json=document)
        if req.method == "POST":
            form = parse_qs(req.content.decode())
            seen.append(form)
            return httpx.Response(200, json={"access_token": form["code"][0]})
        who = req.headers["authorization"].removeprefix("Bearer ")
        number = int(hashlib.sha256(who.encode()).hexdigest()[:7], 16)
        return httpx.Response(
            200,
            json={
                "id": number,
                "sub": who,
                "email": f"{who}@example.com",
                "email_verified": True,
                "name": who,
            },
        )

    for kind in (httpx.AsyncClient, httpx.Client):
        real = kind.__init__

        def patched(self: Any, *args: Any, _real: Any = real, **kwargs: Any) -> None:
            kwargs.setdefault("transport", httpx.MockTransport(answer))
            _real(self, *args, **kwargs)

        monkeypatch.setattr(kind, "__init__", patched)
    return seen


async def _start(
    client: AsyncClient, provider: str = "github", page: str = "/dashboard"
) -> dict[str, list[str]]:
    """Open the provider's page; what the portal sent there."""
    response = await client.get(
        f"/auth/oauth/{provider}/authorize", params={"redirect_after": page}
    )
    assert response.status_code == 302, response.text
    return parse_qs(urlsplit(response.headers["location"]).query)


async def _return(
    client: AsyncClient, state: str, code: str, provider: str = "github"
) -> Response:
    return await client.get(
        f"/auth/oauth/{provider}/callback", params={"code": code, "state": state}
    )


def _signed_in(response: Response) -> bool:
    return response.status_code == 302 and "refresh_token" in response.cookies


def _person() -> str:
    return f"p{uuid.uuid4().hex[:12]}"


def _refused(response: Response) -> bool:
    return (
        response.status_code == 302
        and "error=oauth_invalid_state" in response.headers["location"]
        and "refresh_token" not in response.cookies
    )


@pytest.mark.parametrize("provider", ["github", "google", "oidc"])
async def test_a_link_made_in_another_browser_signs_nobody_in(
    provider: str, browser: Callable[[], AsyncClient], exchanged: list[dict[str, list[str]]]
) -> None:
    sender, reader = browser(), browser()
    state = (await _start(sender, provider))["state"][0]
    # The reader has a sign-in of their own open, so has a cookie too.
    await _start(reader, provider)
    assert _refused(await _return(reader, state, _person(), provider))
    # The code is not spent, so nothing was learnt from the provider either.
    assert exchanged == []
    assert _signed_in(await _return(sender, state, _person(), provider))


async def test_a_browser_without_the_cookie_is_refused(
    browser: Callable[[], AsyncClient], exchanged: list[dict[str, list[str]]]
) -> None:
    state = (await _start(browser()))["state"][0]
    assert _refused(await _return(browser(), state, _person()))
    assert exchanged == []


async def test_a_cookie_of_another_sign_in_does_not_answer(
    browser: Callable[[], AsyncClient], exchanged: list[dict[str, list[str]]]
) -> None:
    """The name of the cookie follows from the state, so a reader's own secret
    can stand under the sender's name; the value still has to match."""
    from api.v1.oauth import _login_cookie_name

    sender, reader = browser(), browser()
    state = (await _start(sender))["state"][0]
    await _start(reader)
    (own,) = reader.cookies.values()
    reader.cookies.set(_login_cookie_name(state), own)
    assert _refused(await _return(reader, state, _person()))
    assert exchanged == []


async def test_two_tabs_finish_in_either_order(
    browser: Callable[[], AsyncClient], exchanged: list[dict[str, list[str]]]
) -> None:
    client = browser()
    first = (await _start(client, page="/projects"))["state"][0]
    second = (await _start(client, "google", page="/scans"))["state"][0]
    done = await _return(client, second, _person(), "google")
    assert _signed_in(done) and done.headers["location"].endswith("/scans")
    done = await _return(client, first, _person())
    assert _signed_in(done) and done.headers["location"].endswith("/projects")


async def test_only_the_newest_sign_ins_are_kept(
    browser: Callable[[], AsyncClient], exchanged: list[dict[str, list[str]]]
) -> None:
    from api.v1.oauth import MAX_OPEN_LOGINS

    client = browser()
    states = [(await _start(client))["state"][0] for _ in range(MAX_OPEN_LOGINS + 2)]
    assert len(client.cookies) == MAX_OPEN_LOGINS
    assert _refused(await _return(client, states[1], _person()))
    assert _signed_in(await _return(client, states[2], _person()))
    assert _signed_in(await _return(client, states[-1], _person()))


@pytest.mark.parametrize("answer", ["signed-in", "declined", "refused-by-the-provider"])
async def test_the_cookie_is_spent_whatever_the_answer(
    answer: str,
    browser: Callable[[], AsyncClient],
    exchanged: list[dict[str, list[str]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from integrations.oauth import github
    from integrations.oauth.base import OAuthExchangeError

    client = browser()
    state = (await _start(client))["state"][0]
    if answer == "declined":
        await client.get(
            "/auth/oauth/github/callback", params={"error": "access_denied", "state": state}
        )
    elif answer == "signed-in":
        assert _signed_in(await _return(client, state, _person()))
        client.cookies.delete("refresh_token")
    else:

        async def refuse(*_a: Any, **_k: Any) -> str:
            raise OAuthExchangeError("no")

        with monkeypatch.context() as patched:
            patched.setattr(github.GitHubOAuthProvider, "exchange_code_for_token", refuse)
            await _return(client, state, _person())
    assert len(client.cookies) == 0
    assert _refused(await _return(client, state, _person()))


@pytest.mark.parametrize("env", ["prod", "dev"])
async def test_the_cookie_is_out_of_reach_of_scripts_and_other_hosts(
    env: str, browser: Callable[[], AsyncClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", env)
    monkeypatch.setenv("OAUTH_STATE_TTL_SECONDS", "120")
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example")
    client = browser()
    response = await client.get("/auth/oauth/github/authorize")
    (morsel,) = SimpleCookie(response.headers["set-cookie"]).values()
    assert morsel["httponly"] and morsel["samesite"] == "lax"
    assert (morsel["path"], morsel["max-age"], morsel["domain"]) == ("/", "120", "")
    assert bool(morsel["secure"]) == (env == "prod")
    assert morsel.key.startswith("__Host-") == (env == "prod")
    # The secret is not in what the provider, and so its logs, get to see.
    assert morsel.value not in response.headers["location"]


@pytest.mark.parametrize(
    ("provider", "exchanged", "supported"),
    [
        ("github", ["S256"], True),
        ("google", ["S256"], True),
        ("oidc", ["plain", "S256"], True),
        ("oidc", ["plain"], False),
        ("oidc", None, False),
        ("oidc", "S256", False),
    ],
    indirect=["exchanged"],
)
async def test_the_code_is_tied_to_the_browser_where_the_provider_can(
    provider: str,
    exchanged: list[dict[str, list[str]]],
    supported: bool,
    browser: Callable[[], AsyncClient],
) -> None:
    client = browser()
    sent = await _start(client, provider)
    assert _signed_in(await _return(client, sent["state"][0], _person(), provider))
    (form,) = exchanged
    if not supported:
        assert "code_challenge" not in sent and "code_challenge_method" not in sent
        assert "code_verifier" not in form
        return
    (verifier,) = form["code_verifier"]
    assert re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier)
    digest = hashlib.sha256(verifier.encode()).digest()
    assert sent["code_challenge"] == [base64.urlsafe_b64encode(digest).decode().rstrip("=")]
    assert sent["code_challenge_method"] == ["S256"]
    assert verifier not in json.dumps(sent)


async def test_a_second_factor_still_completes_the_sign_in(
    browser: Callable[[], AsyncClient], exchanged: list[dict[str, list[str]]]
) -> None:
    from sqlalchemy import update

    from core import totp
    from core.crypto import encrypt_secret
    from core.db import sync_session_scope
    from models import User
    from services.mfa_service import ENCRYPTION_PURPOSE

    person, client = _person(), browser()
    state = (await _start(client))["state"][0]
    assert _signed_in(await _return(client, state, person))
    secret = totp.generate_secret()
    with sync_session_scope() as session:
        session.execute(
            update(User)
            .where(User.email == f"{person}@example.com")
            .values(
                mfa_enabled=True,
                mfa_secret_encrypted=encrypt_secret(secret, purpose=ENCRYPTION_PURPOSE),
            )
        )
        session.commit()
    client.cookies.clear()

    state = (await _start(client))["state"][0]
    waiting = await _return(client, state, person)
    assert not _signed_in(waiting)
    # Spent already: the code screen carries on from the token alone.
    assert len(client.cookies) == 0
    token = parse_qs(waiting.headers["location"].split("#", 1)[1])["mfa_token"][0]
    done = await client.post(
        "/auth/mfa/verify",
        json={
            "mfa_token": token,
            "code": totp.code_at(secret, counter=int(time.time()) // 30),
        },
    )
    assert done.status_code == 200, done.text
    assert "refresh_token" in done.cookies


# ---------------------------------------------------------------------------
# A portal opened on another host name than its public address
# ---------------------------------------------------------------------------


async def test_a_sign_in_opened_on_another_host_moves_and_finishes(
    browser: Callable[[], AsyncClient],
    exchanged: list[dict[str, list[str]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example")
    client = browser()
    page = "/projects?q=a&b=c#x"
    first = await client.get(
        "https://10.0.0.7:8443/auth/oauth/github/authorize", params={"redirect_after": page}
    )
    assert first.status_code == 302
    target = urlsplit(first.headers["location"])
    assert (target.scheme, target.netloc, target.path) == (
        "https",
        "portal.example",
        "/auth/oauth/github/authorize",
    )
    assert parse_qs(target.query) == {"at_public_address": ["1"], "redirect_after": [page]}
    assert "set-cookie" not in first.headers

    second = await client.get(first.headers["location"])
    sent = parse_qs(urlsplit(second.headers["location"]).query)
    assert sent["redirect_uri"] == ["https://portal.example/auth/oauth/github/callback"]
    assert _signed_in(await _return(client, sent["state"][0], _person()))


@pytest.mark.parametrize(
    ("public", "opened"),
    [
        ("https://portal.example", "https://portal.example"),
        ("https://portal.example", "http://PORTAL.example:8080"),
        ("https://portal.example:8443", "https://portal.example"),
        (None, "https://elsewhere.example"),
    ],
)
async def test_a_sign_in_on_the_public_host_is_not_moved(
    browser: Callable[[], AsyncClient],
    exchanged: list[dict[str, list[str]]],
    monkeypatch: pytest.MonkeyPatch,
    public: str | None,
    opened: str,
) -> None:
    monkeypatch.delenv("DOMAIN", raising=False)
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("PORTAL_PUBLIC_URL", public or "")
    response = await browser().get(f"{opened}/auth/oauth/github/authorize")
    assert response.headers["location"].startswith("https://github.com/")


async def test_a_sign_in_is_moved_only_once(
    browser: Callable[[], AsyncClient],
    exchanged: list[dict[str, list[str]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Behind a proxy that rewrites Host, every request looks like another host."""
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example")
    client = browser()
    first = await client.get("https://backend:8000/auth/oauth/github/authorize")
    again = first.headers["location"].replace("https://portal.example", "https://backend:8000")
    second = await client.get(again)
    assert second.headers["location"].startswith("https://github.com/")


@pytest.mark.parametrize("page", ["https://evil.example/", "//evil.example", "/\\evil.example"])
async def test_moving_a_sign_in_never_leaves_the_configured_address(
    browser: Callable[[], AsyncClient],
    exchanged: list[dict[str, list[str]]],
    monkeypatch: pytest.MonkeyPatch,
    page: str,
) -> None:
    """Neither the Host header nor ``redirect_after`` chooses the target, and
    the page is still checked before anybody is sent to it."""
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example")
    client = browser()
    first = await client.get(
        "https://evil.example/auth/oauth/github/authorize",
        params={"redirect_after": page},
        headers={"x-forwarded-host": "evil.example"},
    )
    assert urlsplit(first.headers["location"]).netloc == "portal.example"
    second = await client.get(first.headers["location"])
    state = parse_qs(urlsplit(second.headers["location"]).query)["state"][0]
    done = await _return(client, state, _person())
    assert _signed_in(done)
    assert "evil" not in done.headers["location"]
