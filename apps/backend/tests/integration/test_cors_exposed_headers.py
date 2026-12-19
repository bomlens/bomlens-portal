# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A cross-origin SPA can read ``Retry-After`` on a 429 and a 503.

``Retry-After`` is not a CORS-safelisted response header, so the browser hides
it from JavaScript unless the response names it in
``Access-Control-Expose-Headers``. Same-origin production never notices; a
split deployment, local dev on two ports and the e2e stack (SPA on :5173, API
on :8000) all did: the findings view said "try again in a few seconds" where
the server had named the wait.

Driven through the real app and its middleware stack, so the header list in
``main.py`` is what is tested, not read.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.responses import JSONResponse
from httpx import ASGITransport, AsyncClient, Headers

from main import _cors_origins, app
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _exposed(response_headers: Headers) -> set[str]:
    raw = response_headers.get("access-control-expose-headers", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


async def test_a_rate_limited_answer_exposes_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real limiter on a real route: the 31st client error report a minute."""
    from core.ratelimit import limiter

    monkeypatch.setattr(limiter, "enabled", True)
    origin = _cors_origins[0]
    headers = {"Origin": origin, "X-Forwarded-For": f"198.51.100.{uuid.uuid4().int % 250 + 1}"}
    body = {"message": "boom", "url": "https://portal.example/x"}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        response = None
        for _ in range(40):
            response = await client.post("/v1/client-errors", json=body, headers=headers)
            if response.status_code == 429:
                break

    assert response is not None and response.status_code == 429, "the limiter never refused"
    assert response.headers.get("retry-after"), "the 429 carries no Retry-After"
    assert response.headers["access-control-allow-origin"] == origin
    assert "retry-after" in _exposed(response.headers)


async def test_a_busy_answer_exposes_retry_after() -> None:
    """A 503 with Retry-After, the shape of the findings writes' busy answer."""
    path = f"/__test_busy_{uuid.uuid4().hex}"

    async def busy() -> JSONResponse:
        return JSONResponse(
            {"type": "about:blank", "title": "Busy", "status": 503, "detail": "busy"},
            status_code=503,
            headers={"Retry-After": "5"},
        )

    app.add_api_route(path, busy, methods=["GET"])
    route = app.router.routes[-1]
    try:
        origin = _cors_origins[0]
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            response = await client.get(path, headers={"Origin": origin})
    finally:
        app.router.routes.remove(route)

    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert response.headers["access-control-allow-origin"] == origin
    assert "retry-after" in _exposed(response.headers)
    # The headers exposed before stay exposed.
    assert {"content-disposition", "etag"} <= _exposed(response.headers)


async def test_the_reports_risk_model_header_is_exposed() -> None:
    origin = _cors_origins[0]
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        response = await client.get("/health", headers={"Origin": origin})

    assert "x-risk-model" in _exposed(response.headers)
    assert {"content-disposition", "etag", "retry-after"} <= _exposed(response.headers)
