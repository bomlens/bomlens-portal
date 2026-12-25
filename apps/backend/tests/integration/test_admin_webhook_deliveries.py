"""
``GET /v1/admin/webhook-deliveries``: the inbound webhook history.

Rows are made through the real receivers wherever one can make them; only the
states no receiver can leave on purpose (no outcome, a deleted project) are
written or removed directly. The database is shared between runs, so every
assertion is scoped to the projects the test made.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import delete, select, update

from core.crypto import encrypt_secret
from core.security import create_access_token
from models import GitHubAppCredential, Project, Scan, User, WebhookDelivery
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    unique_suffix,
)

pytestmark = pytest.mark.integration

URL = "/v1/admin/webhook-deliveries"
ITEM_KEYS = {
    "id",
    "provider",
    "delivery_id",
    "event_type",
    "received_at",
    "outcome",
    "kind",
    "project_id",
    "project_name",
    "enqueued_scan_id",
    "redelivery_reprocesses",
    "redelivery_refused",
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _no_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("services.scan_service.enqueue_scan", lambda scan: "task", raising=False)
    monkeypatch.setenv("WEBHOOK_CAPACITY_RETRY_ENABLED", "false")
    monkeypatch.setenv("WEBHOOK_RATE_LIMIT", "1000/minute")


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory(client: AsyncClient):
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    return getattr(app.state, "session_factory", None) or _ensure_state(app)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


@pytest.fixture
async def admin(client: AsyncClient) -> dict[str, str]:
    async with _factory(client)() as session:
        return _bearer(await make_user(session, is_superuser=True))


async def _project(client: AsyncClient, provider: str = "github") -> tuple[Project, str]:
    secret = secrets.token_urlsafe(32)
    async with _factory(client)() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team, name=f"hooked-{unique_suffix()}")
        project.git_url = f"https://git.example.com/acme/{unique_suffix()}"
        project.webhook_secret_encrypted = encrypt_secret(secret)
        project.webhook_provider = provider
        await session.commit()
        await session.refresh(project)
        return project, secret


async def _github(
    client: AsyncClient,
    project: Project,
    secret: str,
    *,
    event: str = "push",
    delivery_id: str | None = None,
    ref: str = "refs/heads/main",
) -> Response:
    body = json.dumps({"ref": ref, "repository": {"clone_url": project.git_url}}).encode()
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return await client.post(
        "/v1/webhooks/github",
        content=body,
        headers={
            "X-Hub-Signature-256": f"sha256={digest}",
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery_id or str(uuid.uuid4()),
        },
    )


async def _list(client: AsyncClient, headers: dict[str, str], **params: Any) -> dict[str, Any]:
    response = await client.get(URL, params=params, headers=headers)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


# ---------------------------------------------------------------------------
# What the receivers leave behind
# ---------------------------------------------------------------------------


async def test_the_list_says_how_each_delivery_ended_newest_first(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    project, secret = await _project(client)
    ping = str(uuid.uuid4())
    push = str(uuid.uuid4())
    second = str(uuid.uuid4())
    await _github(client, project, secret, event="ping", delivery_id=ping)
    scan_id = (await _github(client, project, secret, delivery_id=push)).json()["scan_id"]
    await _github(client, project, secret, delivery_id=second)

    page = await _list(client, admin, project_id=str(project.id))

    assert page["total"] == 3 and page["has_more"] is False
    assert [i["delivery_id"] for i in page["items"]] == [second, push, ping]
    assert [i["outcome"] for i in page["items"]] == ["skipped_active_scan", "enqueued", "ignored"]
    assert all(set(i) == ITEM_KEYS for i in page["items"])
    assert {i["project_name"] for i in page["items"]} == {project.name}
    assert {i["kind"] for i in page["items"]} == {"scan"}
    assert not any(i["redelivery_reprocesses"] for i in page["items"])
    assert [i["enqueued_scan_id"] for i in page["items"]] == [None, scan_id, None]


async def test_a_capacity_skip_is_redeliverable_and_turns_into_enqueued(
    client: AsyncClient, admin: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    project, secret = await _project(client)
    await _github(client, project, secret)
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "1")
    blocked = str(uuid.uuid4())
    await _github(client, project, secret, delivery_id=blocked, ref="refs/heads/other")

    [row] = (await _list(client, admin, delivery_id=blocked))["items"]
    assert row["outcome"] == "skipped_team_at_capacity"
    assert row["redelivery_reprocesses"] is True

    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "10")
    again = await _github(client, project, secret, delivery_id=blocked, ref="refs/heads/other")
    assert again.json()["status"] == "enqueued"

    [after] = (await _list(client, admin, delivery_id=blocked))["items"]
    assert after["id"] == row["id"]
    assert after["outcome"] == "enqueued" and after["redelivery_reprocesses"] is False
    assert after["enqueued_scan_id"] == again.json()["scan_id"]
    assert after["received_at"] > row["received_at"]


@pytest.mark.parametrize("change", ["archived", "no_secret", "other_provider", "deleted"])
async def test_a_project_the_receiver_refuses_makes_a_redelivery_not_run(
    client: AsyncClient,
    admin: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    """The flag is checked against what the real route then answers."""
    project, secret = await _project(client)
    await _github(client, project, secret)
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "1")
    blocked = str(uuid.uuid4())
    await _github(client, project, secret, delivery_id=blocked, ref="refs/heads/other")
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "10")

    async with _factory(client)() as session:
        if change == "deleted":
            await session.execute(delete(Project).where(Project.id == project.id))
        else:
            changes: dict[str, dict[str, Any]] = {
                "archived": {"archived_at": datetime.now(UTC)},
                "no_secret": {"webhook_secret_encrypted": None},
                "other_provider": {"webhook_provider": "gitlab"},
            }
            await session.execute(
                update(Project).where(Project.id == project.id).values(**changes[change])
            )
        await session.commit()

    [row] = (await _list(client, admin, delivery_id=blocked))["items"]
    again = await _github(client, project, secret, delivery_id=blocked, ref="refs/heads/other")

    assert again.status_code == 401
    assert row["outcome"] == "skipped_team_at_capacity"
    assert (row["redelivery_reprocesses"], row["redelivery_refused"]) == (False, True)


async def test_a_retry_ended_by_archiving_is_redeliverable_once_the_project_is_active(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    """The flags are checked against what the real route then answers."""
    project, secret = await _project(client)
    ended = str(uuid.uuid4())
    async with _factory(client)() as session:
        session.add(
            WebhookDelivery(
                provider="github",
                delivery_id=ended,
                event_type="push",
                payload_hash="f" * 64,
                project_id=project.id,
                outcome="skipped_project_archived",
            )
        )
        await session.commit()

    async def archived_at(value: datetime | None) -> dict[str, Any]:
        async with _factory(client)() as session:
            await session.execute(
                update(Project).where(Project.id == project.id).values(archived_at=value)
            )
            await session.commit()
        [row] = (await _list(client, admin, outcome="skipped_project_archived", delivery_id=ended))[
            "items"
        ]
        return dict(row)

    row = await archived_at(datetime.now(UTC))
    assert (row["redelivery_reprocesses"], row["redelivery_refused"]) == (False, True)
    assert (await _github(client, project, secret, delivery_id=ended)).status_code == 401

    row = await archived_at(None)
    assert (row["redelivery_reprocesses"], row["redelivery_refused"]) == (True, False)
    again = await _github(client, project, secret, delivery_id=ended)
    assert again.json()["status"] == "enqueued"


async def test_one_delivery_id_lists_the_row_of_each_project_on_the_repository(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    """GitHub sends one event to every webhook of a repository under one id."""
    first, first_secret = await _project(client)
    second, second_secret = await _project(client)
    async with _factory(client)() as session:
        await session.execute(
            update(Project).where(Project.id == second.id).values(git_url=first.git_url)
        )
        await session.commit()
    shared = str(uuid.uuid4())
    for secret in (first_secret, second_secret):
        response = await _github(client, first, secret, delivery_id=shared)
        assert response.json()["status"] == "enqueued"

    page = await _list(client, admin, delivery_id=shared)

    assert page["total"] == 2
    assert [i["project_id"] for i in page["items"]] == [str(second.id), str(first.id)]
    assert len({i["id"] for i in page["items"]}) == 2


async def test_a_pipeline_hook_that_names_no_pipeline_leaves_no_row(
    client: AsyncClient, admin: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the webhooks guide says about answered hooks with no row."""
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "true")
    project, secret = await _project(client, provider="gitlab")
    response = await client.post(
        f"/v1/webhooks/gitlab/projects/{project.id}/pipeline",
        content=b'{"object_kind": "pipeline"}',
        headers={"X-Gitlab-Token": secret, "X-Gitlab-Event": "Pipeline Hook"},
    )

    assert response.status_code == 200, response.text
    assert (await _list(client, admin, project_id=str(project.id)))["total"] == 0


async def test_an_error_after_the_delivery_is_recorded_leaves_a_row_with_no_outcome(
    client: AsyncClient, admin: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail(*_: Any, **__: Any) -> None:
        raise RuntimeError("boom")

    project, secret = await _project(client)
    monkeypatch.setattr("services.webhook_service._enqueue_source_scan", fail)
    response = await _github(client, project, secret)

    assert response.status_code == 500
    [row] = (await _list(client, admin, project_id=str(project.id)))["items"]
    assert row["outcome"] is None


async def test_a_delivery_with_a_wrong_signature_leaves_no_row(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    project, _ = await _project(client)
    refused = str(uuid.uuid4())
    response = await _github(client, project, "not the secret", delivery_id=refused)

    assert response.status_code == 401
    assert (await _list(client, admin, project_id=str(project.id)))["total"] == 0
    assert (await _list(client, admin, delivery_id=refused))["total"] == 0


async def test_a_gitlab_pipeline_hook_row_is_told_from_a_scan_delivery(
    client: AsyncClient, admin: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "true")
    project, secret = await _project(client, provider="gitlab")
    body = json.dumps(
        {
            "object_kind": "pipeline",
            "object_attributes": {
                "id": 7,
                "sha": "a" * 40,
                "status": "running",
                "created_at": "2020-01-01 00:00:00 UTC",
            },
        }
    ).encode()
    response = await client.post(
        f"/v1/webhooks/gitlab/projects/{project.id}/pipeline",
        content=body,
        headers={"X-Gitlab-Token": secret, "X-Gitlab-Event": "Pipeline Hook"},
    )
    assert response.status_code == 200, response.text

    [row] = (await _list(client, admin, project_id=str(project.id)))["items"]
    assert (row["kind"], row["outcome"], row["provider"]) == ("commit_status", "ignored", "gitlab")


async def test_a_github_app_row_is_a_commit_status_delivery_of_no_project(
    client: AsyncClient, admin: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "true")
    app_id = str(uuid.uuid4().int % 10**12)
    secret = secrets.token_urlsafe(32)
    project, _ = await _project(client)
    async with _factory(client)() as session:
        session.add(
            GitHubAppCredential(
                team_id=project.team_id,
                app_id=app_id,
                private_key_encrypted=encrypt_secret("unused"),
                webhook_secret_encrypted=encrypt_secret(secret),
            )
        )
        await session.commit()
    body = b'{"zen": "x"}'
    delivery = str(uuid.uuid4())
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    response = await client.post(
        "/v1/webhooks/github-app",
        content=body,
        headers={
            "X-Hub-Signature-256": f"sha256={digest}",
            "X-GitHub-Hook-Installation-Target-Type": "integration",
            "X-GitHub-Hook-Installation-Target-ID": app_id,
            "X-GitHub-Event": "ping",
            "X-GitHub-Delivery": delivery,
        },
    )
    assert response.status_code == 200, response.text

    [row] = (await _list(client, admin, delivery_id=f"app:{delivery}"))["items"]
    assert (row["kind"], row["project_id"], row["project_name"]) == ("commit_status", None, None)


async def test_rows_without_a_project_a_scan_or_an_outcome_are_listed(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    project, secret = await _project(client)
    push = str(uuid.uuid4())
    await _github(client, project, secret, delivery_id=push)
    unfinished = str(uuid.uuid4())
    async with _factory(client)() as session:
        session.add(
            WebhookDelivery(
                provider="github",
                delivery_id=unfinished,
                event_type="push",
                payload_hash="f" * 64,
                project_id=project.id,
            )
        )
        await session.commit()

    [blank] = (await _list(client, admin, delivery_id=unfinished))["items"]
    assert blank["outcome"] is None and blank["redelivery_reprocesses"] is False

    async with _factory(client)() as session:
        await session.execute(delete(Scan).where(Scan.project_id == project.id))
        await session.commit()
    [no_scan] = (await _list(client, admin, delivery_id=push))["items"]
    assert (no_scan["outcome"], no_scan["enqueued_scan_id"]) == ("enqueued", None)
    assert no_scan["project_name"] == project.name

    async with _factory(client)() as session:
        await session.execute(delete(Project).where(Project.id == project.id))
        await session.commit()
    [orphan] = (await _list(client, admin, delivery_id=push))["items"]
    assert (orphan["project_id"], orphan["project_name"]) == (None, None)


async def test_neither_the_payload_hash_nor_a_secret_is_in_the_response(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    project, secret = await _project(client)
    await _github(client, project, secret)
    async with _factory(client)() as session:
        stored = (
            await session.execute(
                select(WebhookDelivery.payload_hash, Project.webhook_secret_encrypted)
                .join(Project, Project.id == WebhookDelivery.project_id)
                .where(Project.id == project.id)
            )
        ).one()

    text = (await client.get(URL, params={"project_id": str(project.id)}, headers=admin)).text

    assert secret not in text
    assert stored.payload_hash not in text
    assert str(stored.webhook_secret_encrypted) not in text
    assert "payload_hash" not in text and "api_key" not in text


# ---------------------------------------------------------------------------
# Filters and paging
# ---------------------------------------------------------------------------


CASES = json.loads(
    (Path(__file__).resolve().parents[4] / "tests/contracts/webhook-filter-cases.json").read_text()
)


@pytest.fixture
async def seeded(client: AsyncClient) -> tuple[Project, datetime]:
    """The contract's rows, a day apart, on one project."""
    project, _ = await _project(client)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    async with _factory(client)() as session:
        for day, row in enumerate(CASES["rows"]):
            session.add(
                WebhookDelivery(
                    delivery_id=f"seed-{day}-{project.id}",
                    payload_hash="0" * 64,
                    project_id=project.id,
                    received_at=start + timedelta(days=day),
                    **row,
                )
            )
        await session.commit()
    return project, start


def _days(page: dict[str, Any]) -> list[int]:
    return [int(i["delivery_id"].split("-")[1]) for i in page["items"]]


@pytest.mark.parametrize(
    "case", CASES["cases"], ids=lambda c: json.dumps(c["query"])[:50]
)
async def test_filters(
    client: AsyncClient,
    admin: dict[str, str],
    seeded: tuple[Project, datetime],
    case: dict[str, Any],
) -> None:
    project, _ = seeded
    page = await _list(client, admin, project_id=str(project.id), **case["query"])

    assert _days(page) == case["days"]
    assert page["total"] == len(case["days"])


async def test_delivery_id_is_an_exact_match(
    client: AsyncClient, admin: dict[str, str], seeded: tuple[Project, datetime]
) -> None:
    project, _ = seeded
    assert _days(await _list(client, admin, delivery_id=f"seed-2-{project.id}")) == [2]
    assert (await _list(client, admin, delivery_id="seed-2"))["total"] == 0


async def test_pages_split_the_newest_first_order_and_ties_go_by_id(
    client: AsyncClient, admin: dict[str, str], seeded: tuple[Project, datetime]
) -> None:
    project, start = seeded
    async with _factory(client)() as session:
        await session.execute(
            update(WebhookDelivery)
            .where(WebhookDelivery.project_id == project.id)
            .values(received_at=start)
        )
        await session.commit()

    one = await _list(client, admin, project_id=str(project.id), page_size=3)
    two = await _list(client, admin, project_id=str(project.id), page_size=3, page=2)

    ids = [i["id"] for i in one["items"] + two["items"]]
    assert ids == sorted(ids, reverse=True) and len(ids) == 4
    assert (one["has_more"], two["has_more"], two["total"]) == (True, False, 4)


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------

BAD_PARAMS = [
    {"provider": "bitbucket"},
    {"outcome": "duplicate"},
    {"outcome": "nope"},
    {"project_id": "not-a-uuid"},
    {"event_type": "x" * 65},
    {"event_type": "push\x00"},
    {"event_type": "push\n"},
    {"event_type": ""},
    {"delivery_id": "x" * 129},
    {"delivery_id": "a\x00b"},
    {"delivery_id": "a\x85b"},
    {"from": "yesterday"},
    {"to": "2026-13-01T00:00:00Z"},
    # A bound that cannot be expressed in UTC.
    {"from": "0001-01-01T00:00:00+14:00"},
    {"to": "9999-12-31T23:59:59-12:00"},
    {"page": "0"},
    {"page_size": "201"},
]


@pytest.mark.parametrize("params", BAD_PARAMS, ids=lambda p: repr(p)[:40])
async def test_a_bad_parameter_is_a_422_problem(
    client: AsyncClient, admin: dict[str, str], params: dict[str, str]
) -> None:
    response = await client.get(URL, params=params, headers=admin)

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith("application/problem+json")


async def test_the_longest_stored_values_are_accepted(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    await _list(client, admin, event_type="x" * 64, delivery_id="y" * 128)


@pytest.mark.parametrize("who", ["anonymous", "developer", "group_admin"])
@pytest.mark.parametrize("params", [{}, {"outcome": "nope"}, {"delivery_id": "a\x00b"}])
async def test_only_a_super_admin_gets_an_answer_and_refusal_comes_before_422(
    client: AsyncClient, who: str, params: dict[str, str]
) -> None:
    headers: dict[str, str] = {}
    if who != "anonymous":
        async with _factory(client)() as session:
            team = await make_team(session, organization=await make_organization(session))
            user = await make_user(session)
            await make_membership(session, user=user, team=team, role=who)
            headers = _bearer(user)

    response = await client.get(URL, params=params, headers=headers)

    assert response.status_code == (401 if who == "anonymous" else 404), response.text


@pytest.fixture
async def drop_demo_after(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[None]:
    """Leave no demo organisation: ``seed_demo._seed`` only tops up an existing one."""
    monkeypatch.setenv("APP_ENV", "dev")
    yield
    from scripts import reset_demo

    # The last active super admin cannot be dropped, so keep one outside the demo.
    async with _factory(client)() as session:
        await make_user(session, is_superuser=True)
    await reset_demo._drop_demo()


async def test_the_demo_shows_only_the_demo_organisations_deliveries(
    client: AsyncClient,
    admin: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    drop_demo_after: None,
) -> None:
    from services.demo_scope import DEMO_ORG_SLUG

    async with _factory(client)() as session:
        from models import Organization

        org = (
            await session.execute(select(Organization).where(Organization.slug == DEMO_ORG_SLUG))
        ).scalar_one_or_none() or await make_organization(session, slug=DEMO_ORG_SLUG)
        team = await make_team(session, organization=org)
        demo_project = await make_project(session, team=team)
    other, _ = await _project(client)
    ids = {}
    async with _factory(client)() as session:
        for name, project_id in (("demo", demo_project.id), ("other", other.id), ("none", None)):
            ids[name] = f"{name}-{unique_suffix()}"
            session.add(
                WebhookDelivery(
                    provider="github",
                    delivery_id=ids[name],
                    event_type="push",
                    payload_hash="0" * 64,
                    project_id=project_id,
                )
            )
        await session.commit()

    async def seen() -> set[str]:
        return {
            name
            for name, delivery_id in ids.items()
            if (await _list(client, admin, delivery_id=delivery_id))["total"]
        }

    assert await seen() == {"demo", "other", "none"}
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    assert await seen() == {"demo"}
