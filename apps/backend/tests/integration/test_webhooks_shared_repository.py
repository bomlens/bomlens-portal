# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Several projects may register one repository, each with its own webhook secret.

The delivery belongs to the project whose secret signed it, never to whichever
row the database returned first: otherwise one team's secret could start
another team's scan, or be refused for its own project.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select

from core.crypto import encrypt_secret
from models import Project, Scan
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team, unique_suffix

pytestmark = pytest.mark.integration

PROVIDERS = ("github", "gitlab")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _no_broker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "services.scan_service.enqueue_scan", lambda _scan: "celery-task-fake", raising=False
    )


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory(client: AsyncClient):  # type: ignore[no-untyped-def]
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    return getattr(app.state, "session_factory", None) or _ensure_state(app)


async def _projects(
    client: AsyncClient, provider: str, shared_secrets: list[str | None]
) -> tuple[str, list[uuid.UUID]]:
    """One project per entry, each in its own team, all on one new repository.

    A ``None`` entry gets a ciphertext that cannot be decrypted. They are
    created oldest first.
    """
    url = f"https://example.com/acme/shared-{unique_suffix()}"
    ids: list[uuid.UUID] = []
    async with _factory(client)() as session:
        org = await make_organization(session)
        for index, secret in enumerate(shared_secrets):
            team = await make_team(session, organization=org)
            project = await make_project(session, team=team, git_url=url)
            project.webhook_secret_encrypted = (
                "not-a-token" if secret is None else encrypt_secret(secret)
            )
            project.webhook_provider = provider
            project.created_at = datetime.now(UTC) - timedelta(days=10 - index)
            await session.commit()
            ids.append(project.id)
    return url, ids


async def _deliver(client: AsyncClient, provider: str, url: str, secret: str) -> Response:
    if provider == "github":
        body = json.dumps({"ref": "refs/heads/main", "repository": {"clone_url": url}}).encode()
        digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        headers = {
            "X-Hub-Signature-256": f"sha256={digest}",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": str(uuid.uuid4()),
        }
    else:
        body = json.dumps(
            {"ref": "refs/heads/main", "project": {"git_http_url": url}}
        ).encode()
        headers = {
            "X-Gitlab-Token": secret,
            "X-Gitlab-Event": "Push Hook",
            "X-Gitlab-Webhook-UUID": str(uuid.uuid4()),
        }
    headers["Content-Type"] = "application/json"
    return await client.post(f"/v1/webhooks/{provider}", content=body, headers=headers)


async def _scanned(client: AsyncClient, ids: list[uuid.UUID]) -> list[int]:
    async with _factory(client)() as session:
        rows = (
            await session.execute(select(Scan.project_id).where(Scan.project_id.in_(ids)))
        ).scalars().all()
    return [rows.count(project_id) for project_id in ids]


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_each_secret_reaches_only_its_own_project(
    client: AsyncClient, provider: str
) -> None:
    first, second = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    url, ids = await _projects(client, provider, [first, second])

    # The younger project first: a lookup that takes the oldest row would
    # refuse this one.
    response = await _deliver(client, provider, url, second)
    assert response.json()["status"] == "enqueued", response.text
    assert await _scanned(client, ids) == [0, 1]

    response = await _deliver(client, provider, url, first)
    assert response.json()["status"] == "enqueued", response.text
    assert await _scanned(client, ids) == [1, 1]


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_a_secret_of_none_of_them_starts_nothing(
    client: AsyncClient, provider: str
) -> None:
    url, ids = await _projects(
        client, provider, [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    )
    response = await _deliver(client, provider, url, secrets.token_urlsafe(32))
    assert response.status_code == 401, response.text
    assert await _scanned(client, ids) == [0, 0]


async def test_an_unreadable_secret_does_not_block_the_others(client: AsyncClient) -> None:
    secret = secrets.token_urlsafe(32)
    url, ids = await _projects(client, "github", [None, secret])
    response = await _deliver(client, "github", url, secret)
    assert response.json()["status"] == "enqueued", response.text
    assert await _scanned(client, ids) == [0, 1]


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_an_archived_project_receives_nothing(client: AsyncClient, provider: str) -> None:
    secret = secrets.token_urlsafe(32)
    url, ids = await _projects(client, provider, [secret])
    async with _factory(client)() as session:
        project = await session.get(Project, ids[0])
        assert project is not None
        project.archived_at = datetime.now(UTC)
        await session.commit()
    response = await _deliver(client, provider, url, secret)
    assert response.status_code == 401, response.text
    assert await _scanned(client, ids) == [0]


@pytest.mark.parametrize("by_id", [False, True], ids=["oldest", "same-age-lowest-id"])
async def test_one_shared_secret_goes_to_a_fixed_project(
    client: AsyncClient, by_id: bool
) -> None:
    """The portal issues each secret at random, so this takes a copied value."""
    secret = secrets.token_urlsafe(32)
    url, ids = await _projects(client, "github", [secret, secret])
    async with _factory(client)() as session:
        stamp = datetime.now(UTC) - timedelta(days=30)
        if by_id:
            # Update the higher id first, so row order alone would pick it.
            order = sorted(ids, reverse=True)
            for project_id in order:
                project = await session.get(Project, project_id)
                assert project is not None
                project.created_at = stamp
                await session.commit()
            winner = min(ids)
        else:
            # The project inserted last is the oldest.
            project = await session.get(Project, ids[1])
            assert project is not None
            project.created_at = stamp
            await session.commit()
            winner = ids[1]

    response = await _deliver(client, "github", url, secret)
    assert response.json()["status"] == "enqueued", response.text
    assert await _scanned(client, ids) == [int(project_id == winner) for project_id in ids]
