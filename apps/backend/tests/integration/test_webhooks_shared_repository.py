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
import threading
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
import structlog
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import delete, select

from core.crypto import encrypt_secret
from models import Project, Scan, WebhookDelivery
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


async def _deliver(
    client: AsyncClient,
    provider: str,
    url: str,
    secret: str,
    *,
    delivery_id: str | None = None,
    query: str = "",
) -> Response:
    delivery_id = delivery_id or str(uuid.uuid4())
    if provider == "github":
        body = json.dumps({"ref": "refs/heads/main", "repository": {"clone_url": url}}).encode()
        digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        headers = {
            "X-Hub-Signature-256": f"sha256={digest}",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": delivery_id,
        }
    else:
        body = json.dumps(
            {"ref": "refs/heads/main", "project": {"git_http_url": url}}
        ).encode()
        headers = {
            "X-Gitlab-Token": secret,
            "X-Gitlab-Event": "Push Hook",
            "X-Gitlab-Webhook-UUID": delivery_id,
        }
    headers["Content-Type"] = "application/json"
    return await client.post(f"/v1/webhooks/{provider}{query}", content=body, headers=headers)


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


async def _delivery_projects(client: AsyncClient, delivery_id: str) -> list[uuid.UUID | None]:
    async with _factory(client)() as session:
        return list(
            (
                await session.execute(
                    select(WebhookDelivery.project_id).where(
                        WebhookDelivery.delivery_id == delivery_id
                    )
                )
            ).scalars()
        )


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_one_delivery_id_is_scanned_once_per_project(
    client: AsyncClient, provider: str
) -> None:
    """GitHub sends one delivery id to every webhook of a repository. Each
    project is scanned, a repeat to either one is its own duplicate, and the
    rows of deleted projects may share the id."""
    pair = [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    url, ids = await _projects(client, provider, pair)
    delivery_id = str(uuid.uuid4())

    for expected in ("enqueued", "duplicate"):
        for secret in pair:
            response = await _deliver(client, provider, url, secret, delivery_id=delivery_id)
            assert response.status_code == 200, response.text
            assert response.json()["status"] == expected, response.text
        assert await _scanned(client, ids) == [1, 1]
    assert set(await _delivery_projects(client, delivery_id)) == set(ids)

    for project_id in ids:
        async with _factory(client)() as session:
            await session.execute(delete(Project).where(Project.id == project_id))
            await session.commit()
    assert await _delivery_projects(client, delivery_id) == [None, None]


async def test_a_capacity_skip_stays_with_its_project(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    url, ids = await _projects(client, "github", pair)
    delivery_id = str(uuid.uuid4())
    monkeypatch.setattr(
        "tasks.webhook_capacity_retry.webhook_capacity_retry_task.apply_async",
        lambda **_kwargs: None,
    )

    async def _full(*_args: object, **_kwargs: object) -> str:
        return "skipped_team_at_capacity"

    with monkeypatch.context() as full:
        full.setattr("services.webhook_service.capacity_guard_reason", _full)
        first = await _deliver(client, "github", url, pair[0], delivery_id=delivery_id)
    assert first.json()["status"] == "skipped_team_at_capacity", first.text

    second = await _deliver(client, "github", url, pair[1], delivery_id=delivery_id)
    assert second.json()["status"] == "enqueued", second.text
    async with _factory(client)() as session:
        rows = (
            await session.execute(
                select(WebhookDelivery.project_id, WebhookDelivery.outcome).where(
                    WebhookDelivery.delivery_id == delivery_id
                )
            )
        ).tuples()
        assert dict(rows.all()) == {ids[0]: "skipped_team_at_capacity", ids[1]: "enqueued"}

    # The first project's own redelivery still runs.
    again = await _deliver(client, "github", url, pair[0], delivery_id=delivery_id)
    assert again.json()["status"] == "enqueued", again.text
    assert await _scanned(client, ids) == [1, 1]


async def test_a_repository_delivery_cannot_use_the_app_prefix(client: AsyncClient) -> None:
    """``app:`` names the GitHub App's deliveries, which have their own
    duplicate check."""
    secret = secrets.token_urlsafe(32)
    url, ids = await _projects(client, "github", [secret])
    delivery_id = f"app:{uuid.uuid4()}"
    response = await _deliver(client, "github", url, secret, delivery_id=delivery_id)
    assert response.status_code == 400, response.text
    assert await _delivery_projects(client, delivery_id) == []
    assert await _scanned(client, ids) == [0]


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_a_query_string_on_the_payload_url_is_ignored(
    client: AsyncClient, provider: str
) -> None:
    """The guide tells people to tell the webhooks of one repository apart by
    a query string. It picks nothing: here it names the other project."""
    pair = [secrets.token_urlsafe(32), secrets.token_urlsafe(32)]
    url, ids = await _projects(client, provider, pair)
    response = await _deliver(client, provider, url, pair[1], query=f"?project={ids[0]}")
    assert response.json()["status"] == "enqueued", response.text
    assert await _scanned(client, ids) == [0, 1]


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize(("count", "in_thread"), [(1, False), (2, True)])
async def test_several_secrets_are_compared_off_the_event_loop(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    count: int,
    in_thread: bool,
) -> None:
    from services import webhook_service

    name = "verify_github_signature" if provider == "github" else "verify_gitlab_token"
    real = getattr(webhook_service, name)
    threads: list[int] = []

    def _spy(*args: object) -> bool:
        threads.append(threading.get_ident())
        return bool(real(*args))

    monkeypatch.setattr(webhook_service, name, _spy)
    shared = [secrets.token_urlsafe(32) for _ in range(count)]
    url, _ids = await _projects(client, provider, shared)
    response = await _deliver(client, provider, url, shared[-1])
    assert response.json()["status"] == "enqueued", response.text
    assert len(threads) == count
    assert [ident != threading.get_ident() for ident in threads] == [in_thread] * count


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_the_refusal_log_lists_a_few_projects_and_the_count(
    client: AsyncClient, provider: str
) -> None:
    url, ids = await _projects(client, provider, [secrets.token_urlsafe(32) for _ in range(7)])
    with structlog.testing.capture_logs() as logs:
        response = await _deliver(client, provider, url, secrets.token_urlsafe(32))
    assert response.status_code == 401, response.text
    refused = [entry for entry in logs if entry["event"].endswith("_invalid")]
    assert len(refused) == 1, logs
    assert refused[0]["project_count"] == 7
    assert refused[0]["project_ids"] == [str(project_id) for project_id in ids[:5]]
