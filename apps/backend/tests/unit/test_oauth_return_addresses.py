# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The two addresses a sign-in through a provider passes through.

The provider returns to the callback, which compares its address with the one
registered. Behind a proxy that ends TLS the request says http, so the callback
was announced as http too. The portal then returns to the front end, which may
be served under a path.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import ASGITransport, AsyncClient
from structlog.testing import capture_logs

_ADDRESS_KEYS = (
    "DOMAIN",
    "PORTAL_PUBLIC_URL",
    "OAUTH_LOGIN_REDIRECT_DEFAULT",
    "OAUTH_LOGIN_REDIRECT_FAILURE",
)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _ADDRESS_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GITHUB_CLIENT_ID", "an-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "a-secret")


@pytest.mark.parametrize(
    ("env", "callback"),
    [
        ({"DOMAIN": "portal.example"}, "https://portal.example"),
        (
            {"DOMAIN": "portal.example", "PORTAL_PUBLIC_URL": "https://sca.example/portal/"},
            "https://sca.example/portal",
        ),
        ({"PORTAL_PUBLIC_URL": "http://10.0.0.5:8080"}, "http://10.0.0.5:8080"),
        # Unknown address: the request's own, as before.
        ({}, "http://asked.example"),
        ({"PORTAL_PUBLIC_URL": "not an address"}, "http://asked.example"),
    ],
)
async def test_the_provider_returns_to_the_public_address(
    env: dict[str, str], callback: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    for key, value in env.items():
        monkeypatch.setenv(key, value)
    # The same host, over the http a proxy that ends TLS passes on. Another
    # host is first moved to this one (test_oauth_login_binding.py).
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url=f"http://{urlsplit(callback).hostname}"
    ) as client:
        response = await client.get("/auth/oauth/github/authorize")
    assert response.status_code == 302, response.text
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["redirect_uri"] == [f"{callback}/auth/oauth/github/callback"]


@pytest.mark.parametrize("path", ["authorize", "callback?code=c&state=s"])
@pytest.mark.parametrize("address", [None, "not an address"])
async def test_the_request_names_no_address_outside_development(
    path: str, address: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.db import get_db
    from main import app

    monkeypatch.setenv("APP_ENV", "prod")
    if address:
        monkeypatch.setenv("PORTAL_PUBLIC_URL", address)
    app.dependency_overrides[get_db] = lambda: None
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://asked.example"
        ) as client:
            response = await client.get(f"/auth/oauth/github/{path}")
    finally:
        app.dependency_overrides.pop(get_db)
    assert response.status_code == 503, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "PORTAL_PUBLIC_URL" in response.json()["detail"]
    assert "asked.example" not in response.text


async def test_an_unregistered_callback_is_not_a_cancelled_sign_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from main import app

    monkeypatch.setenv("DOMAIN", "portal.example")
    with capture_logs() as logs:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://asked.example"
        ) as client:
            response = await client.get(
                "/auth/oauth/github/callback", params={"error": "redirect_uri_mismatch"}
            )
    assert response.headers["location"].endswith("?error=oauth_failed")
    (entry,) = [e for e in logs if e["event"] == "oauth_callback_address_not_registered"]
    assert entry["portal_address"] + entry["callback_path"] == (
        "https://portal.example/auth/oauth/github/callback"
    )


async def test_the_code_is_exchanged_for_the_same_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A provider refuses the exchange when the two differ."""
    from api.v1 import oauth
    from core.db import get_db
    from main import app
    from services.oauth_service import OAuthInvalidState

    seen: list[str] = []

    async def complete(_session: object, **kwargs: str) -> None:
        seen.append(kwargs["redirect_uri"])
        raise OAuthInvalidState("stop here")

    monkeypatch.setattr(oauth, "complete_oauth", complete)
    monkeypatch.setenv("DOMAIN", "portal.example")
    app.dependency_overrides[get_db] = lambda: None
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://asked.example"
        ) as client:
            await client.get("/auth/oauth/github/callback", params={"code": "c", "state": "s"})
    finally:
        app.dependency_overrides.pop(get_db)
    assert seen == ["https://portal.example/auth/oauth/github/callback"]


@pytest.mark.parametrize(
    ("env", "target", "lands"),
    [
        (
            {"PORTAL_PUBLIC_URL": "https://a.example/sca"},
            "/projects",
            "https://a.example/sca/projects",
        ),
        # Already under the path the front end is served at.
        ({"PORTAL_PUBLIC_URL": "https://a.example/sca"}, "/sca/x", "https://a.example/sca/x"),
        ({"PORTAL_PUBLIC_URL": "https://a.example/sca"}, "/sca?a=1", "https://a.example/sca?a=1"),
        ({"PORTAL_PUBLIC_URL": "https://a.example/sca"}, "/scans", "https://a.example/sca/scans"),
        ({"PORTAL_PUBLIC_URL": "https://a.example"}, "/projects", "https://a.example/projects"),
        # The setting's own page is not part of the answer; its host is.
        (
            {
                "PORTAL_PUBLIC_URL": "https://a.example/sca",
                "OAUTH_LOGIN_REDIRECT_DEFAULT": "https://a.example/sca/home",
            },
            "/projects",
            "https://a.example/sca/projects",
        ),
        (
            {
                "PORTAL_PUBLIC_URL": "https://a.example/sca",
                "OAUTH_LOGIN_REDIRECT_DEFAULT": "https://b.example/home",
            },
            "/projects",
            "https://b.example/projects",
        ),
        ({"PORTAL_PUBLIC_URL": "https://a.example/sca"}, None, "https://a.example/sca"),
    ],
)
def test_a_page_asked_for_keeps_the_path_of_the_front_end(
    env: dict[str, str], target: str | None, lands: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.v1.oauth import _absolute_redirect

    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert _absolute_redirect(target) == lands
