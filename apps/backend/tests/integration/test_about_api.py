# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""API tests for the About surface — ``GET /v1/about`` and its notice route.

These run without a database. The endpoints touch no tables; the only DB user in
the request path is ``get_current_user``, so the authenticated cases override it
and the unauthenticated case exercises the real dependency with a stub session.
That keeps the suite honest about what it covers — the auth gate and the response
contract — without making a license-notice test depend on alembic.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from core.security import get_current_user
from services.about_service import NOTICE_DOCUMENTS, notice_dir

pytestmark = pytest.mark.anyio


class _StubUser:
    """Minimal stand-in for the authenticated user the routes never read."""

    id = "00000000-0000-0000-0000-000000000001"
    email = "reader@example.com"
    is_active = True
    is_superuser = False


async def _stub_session() -> AsyncIterator[None]:
    """Stands in for get_db so no engine is created."""
    yield None


@pytest.fixture
def app() -> Any:
    from core.db import get_db
    from main import app as fastapi_app

    fastapi_app.dependency_overrides[get_db] = _stub_session
    yield fastapi_app
    fastapi_app.dependency_overrides.clear()


@pytest.fixture
def authed_app(app: Any) -> Any:
    app.dependency_overrides[get_current_user] = lambda: _StubUser()
    return app


@pytest.fixture
async def client(authed_app: Any) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=authed_app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def anon_client(app: Any) -> AsyncIterator[AsyncClient]:
    """Real auth dependency — for the 401 cases."""
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


# --- auth gate ---------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    ["/v1/about", "/v1/about/notices/license"],
)
async def test_requires_authentication(anon_client: AsyncClient, path: str) -> None:
    """CLAUDE.md rule #12 — neither route is part of the public surface."""
    response = await anon_client.get(path)

    assert response.status_code == 401


# --- GET /v1/about -----------------------------------------------------------
async def test_about_returns_identity_and_documents(client: AsyncClient) -> None:
    response = await client.get("/v1/about")

    assert response.status_code == 200
    body = response.json()
    assert body["product"] == "BomLens Portal"
    assert body["license_spdx_id"] == "Apache-2.0"
    assert body["copyright"] == "Copyright 2026 BomLens Portal contributors"
    assert body["source_url"] == "https://github.com/bomlens/bomlens-portal"
    assert body["version"]

    ids = [doc["id"] for doc in body["documents"]]
    assert ids == [doc.id for doc in NOTICE_DOCUMENTS]


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("false", False)])
async def test_about_reports_the_findings_flag_at_request_time(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, value: str, expected: bool
) -> None:
    """The SPA offers the DevSecOps Findings view from this key. It is read per
    request, so changing the variable changes the next answer without a restart."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", value)
    first = (await client.get("/v1/about")).json()["features"]
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false" if expected else "true")
    second = (await client.get("/v1/about")).json()["features"]

    assert first["security_finding_states"] is expected
    assert second["security_finding_states"] is (not expected)


@pytest.mark.parametrize(
    ("key", "variable"),
    [
        ("services", "SERVICES_ENABLED"),
        ("finding_priority", "PRIORITY_STORAGE_ENABLED"),
        ("group_cascade", "GROUP_CASCADE_ENABLED"),
        ("check_policies", "CHECK_POLICIES_WRITE_ENABLED"),
        ("change_requests", "CHANGE_REQUESTS_ENABLED"),
        ("gate_checks", "GATE_CHECKS_ENABLED"),
        ("risk_v2", "RISK_V2_ENABLED"),
        ("vcs_connections", "VCS_CONNECTIONS_ENABLED"),
    ],
)
@pytest.mark.parametrize(("value", "expected"), [("true", True), ("false", False)])
async def test_about_reports_the_services_screen_flags(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    key: str,
    variable: str,
    value: str,
    expected: bool,
) -> None:
    """The SPA draws the Services screens and their write controls from these."""
    monkeypatch.setenv(variable, value)
    features = (await client.get("/v1/about")).json()["features"]

    assert features[key] is expected


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("false", False)])
async def test_about_reports_the_gate_verdict_screens(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, value: str, expected: bool
) -> None:
    """The verdict history and pages; the switch also needs the repost task."""
    from core.config import GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", value)
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    features = (await client.get("/v1/about")).json()["features"]

    assert features["gate_verdicts"] is expected


@pytest.mark.parametrize(
    ("pending", "forgery", "expected"),
    [
        ("false", "false", False),
        ("true", "false", True),
        ("false", "true", True),
        ("true", "true", True),
    ],
)
async def test_about_reports_the_commit_status_guard(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    pending: str,
    forgery: str,
    expected: bool,
) -> None:
    """True while either 4-14 switch is effectively on (audit action filter)."""
    from core.config import COMMIT_STATUS_GUARD_TASK, GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "commit-status-guard",
        {"task": COMMIT_STATUS_GUARD_TASK, "schedule": 60.0},
    )
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", pending)
    monkeypatch.setenv("COMMIT_STATUS_FORGERY_CHECK_ENABLED", forgery)
    features = (await client.get("/v1/about")).json()["features"]

    assert features["commit_status_guard"] is expected


@pytest.mark.parametrize(
    ("engine", "demo", "expected"),
    [("bomlens", "false", True), ("bomlens", "true", None), ("inprocess", "false", None)],
)
async def test_about_says_whether_source_scans_can_be_matched(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, engine: str, demo: str, expected: Any
) -> None:
    """Not whether a match service is registered: that is for some people only."""
    monkeypatch.setenv("SCAN_ENGINE", engine)
    monkeypatch.setenv("DEMO_READ_ONLY", demo)
    features = (await client.get("/v1/about")).json()["features"]
    assert features.get("source_match") is expected


@pytest.mark.parametrize("value", ["false", "", "maybe"])
async def test_about_leaves_out_the_gate_exception_switch_while_off(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    """Unit 4-24: the key says that the deployment turned it on for every
    organization, not what one of them chose."""
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", value)
    features = (await client.get("/v1/about")).json()["features"]
    assert "gate_field_reflects_exceptions" not in features

    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", "true")
    features = (await client.get("/v1/about")).json()["features"]
    assert features["gate_field_reflects_exceptions"] is True


async def test_about_document_list_carries_sizes(client: AsyncClient) -> None:
    """Sizes are real in a complete deployment — a null would mean a missing file."""
    response = await client.get("/v1/about")

    for doc in response.json()["documents"]:
        assert doc["size_bytes"] is not None, doc["id"]
        assert doc["size_bytes"] > 0
        assert doc["filename"]
        assert doc["title"]
        assert doc["description"]


async def test_about_is_role_free(client: AsyncClient) -> None:
    """A plain developer reads it — notices gated to admins would be pointless."""
    assert _StubUser.is_superuser is False

    response = await client.get("/v1/about")

    assert response.status_code == 200


# --- GET /v1/about/notices/{id} ----------------------------------------------
@pytest.mark.parametrize("document_id", [doc.id for doc in NOTICE_DOCUMENTS])
async def test_notice_is_served_as_plain_text(
    client: AsyncClient, document_id: str
) -> None:
    response = await client.get(f"/v1/about/notices/{document_id}")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "charset=utf-8" in response.headers["content-type"]
    assert response.text.strip()


async def test_notice_body_is_byte_identical_to_the_shipped_file(
    client: AsyncClient,
) -> None:
    """Verbatim: a reflowed or truncated license text is not the license."""
    base = notice_dir()
    assert base is not None

    response = await client.get("/v1/about/notices/license")

    assert response.text == (base / "LICENSE").read_text(encoding="utf-8")


async def test_third_party_notice_carries_the_upstream_attribution(
    client: AsyncClient,
) -> None:
    """The Apache-2.0 §4(d) credit has to reach the browser, not just the image."""
    response = await client.get("/v1/about/notices/third-party-notices")

    assert response.status_code == 200
    assert "SK Telecom Co., Ltd." in response.text
    assert "github.com/sktelecom/bomlens" in response.text
    assert "GPL-2.0 WITH Classpath-exception-2.0" in response.text


async def test_unknown_notice_is_a_problem_json_404(client: AsyncClient) -> None:
    response = await client.get("/v1/about/notices/not-a-document")

    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert body["status"] == 404
    assert body["title"]
    assert body["instance"] == "/v1/about/notices/not-a-document"


async def test_path_traversal_in_the_id_is_a_404_not_a_file_read(
    client: AsyncClient,
) -> None:
    """The id is looked up in a fixed catalogue, never joined onto a path.

    A traversal attempt cannot reach the filesystem: unknown ids stop at the
    dict lookup. Encoded separators are what a router would otherwise decode
    into a path segment.
    """
    for hostile in ("..%2F..%2Fetc%2Fpasswd", "%2Fetc%2Fpasswd", "license%00"):
        response = await client.get(f"/v1/about/notices/{hostile}")

        assert response.status_code == 404, hostile
        assert "root:" not in response.text
