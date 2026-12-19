# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code host connections: routes, lifecycle, secrets and resolution (unit 4-07).

The host is never contacted: ``integrations.vcs.base.httpx.AsyncClient`` is
replaced by a client on an ``httpx.MockTransport`` that answers ``GET /user``
with the recorded user of the token, and DNS screening is replaced by a
recorder (the screen itself is unit-tested with address literals).
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update
from structlog.testing import capture_logs

from core.security import create_access_token
from models import AuditLog, GitHubAppCredential, GitHubAppInstallation, User, VcsConnection
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_project, make_team, make_user

pytestmark = pytest.mark.integration

TOKEN_A = "glpat-integration-token-aaaa"  # noqa: S105
TOKEN_B = "glpat-integration-token-bbbb"  # noqa: S105
REFUSED = "glpat-refused-token"  # noqa: S105
USERS = {
    TOKEN_A: {"id": 4021, "username": "probe-owner"},
    TOKEN_B: {"id": 5150, "username": "portal-bot"},
}
BASE = "/v1/admin/vcs-connections"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def app():  # noqa: ANN201
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:  # noqa: ANN001
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    """A fake code host behind the adapters' own client construction."""
    seen: dict[str, list[Any]] = {"requests": [], "screened": []}
    real = httpx.AsyncClient

    def handle(request: httpx.Request) -> httpx.Response:
        seen["requests"].append(request)
        token = request.headers.get("PRIVATE-TOKEN") or request.headers.get(
            "Authorization", ""
        ).removeprefix("Bearer ")
        if request.url.path.endswith("/user") and token in USERS:
            return httpx.Response(200, json=USERS[token], request=request)
        return httpx.Response(401, json={"message": f"401 Unauthorized {token}"}, request=request)

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        return real(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr("integrations.vcs.base.httpx.AsyncClient", factory)
    monkeypatch.setattr(
        "services.vcs_connection_service.screen_code_host",
        lambda name: seen["screened"].append(name),
    )
    return seen


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "true")


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def _factory(client: AsyncClient):  # noqa: ANN202
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _seed(client: AsyncClient):  # noqa: ANN202
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        group = await make_team(session, organization=org)
        other = await make_team(session, organization=org)
        admin = await make_user(session, is_superuser=True)
        group_admin = await make_user(session)
        await make_membership(session, user=group_admin, team=group, role="group_admin")
    return org, group, other, admin, group_admin


def _create_body(group_ids: list[uuid.UUID], **over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "host_kind": "gitlab",
        "name": f"gl-{uuid.uuid4().hex[:8]}",
        "base_url": "https://gitlab.example.test/",
        "token": TOKEN_A,
        "group_ids": [str(g) for g in group_ids],
    }
    body.update(over)
    return body


# -- switch off -----------------------------------------------------------


ROUTES = [
    ("GET", BASE),
    ("POST", BASE),
    ("GET", f"{BASE}/{uuid.uuid4()}"),
    ("PATCH", f"{BASE}/{uuid.uuid4()}"),
    ("PUT", f"{BASE}/{uuid.uuid4()}/token"),
    ("DELETE", f"{BASE}/{uuid.uuid4()}"),
    ("PUT", f"/v1/admin/github-app-credentials/{uuid.uuid4()}/commit-statuses"),
    ("PUT", BASE),
    ("GET", f"{BASE}/"),
]


@pytest.mark.parametrize(("method", "path"), ROUTES)
async def test_switched_off_every_route_is_absent(client, method: str, path: str) -> None:
    _, _, _, admin, _ = await _seed(client)
    for headers in (_bearer(admin), {}):
        response = await client.request(method, path, headers=headers, json={"enabled": True})
        assert response.status_code == 404, (method, path, response.status_code)


async def test_switched_off_the_document_has_no_connection_routes(app, monkeypatch) -> None:
    monkeypatch.delenv("VCS_CONNECTIONS_ENABLED", raising=False)
    off = app.openapi()
    assert not [p for p in off["paths"] if "vcs-connections" in p or "commit-statuses" in p]
    assert "post_commit_statuses" not in json.dumps(off)
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "true")
    on = app.openapi()
    assert f"{BASE}/{{connection_id}}/token" in on["paths"]
    assert "/v1/admin/github-app-credentials/{credential_id}/commit-statuses" in on["paths"]
    monkeypatch.delenv("VCS_CONNECTIONS_ENABLED")
    assert app.openapi()["paths"].keys() == off["paths"].keys()


async def test_switched_off_nothing_resolves(client, host, monkeypatch) -> None:  # noqa: ARG001
    from services.vcs_connection_service import resolve_status_publisher

    _, group, _, admin, _ = await _seed(client)
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "true")
    created = await client.post(BASE, headers=_bearer(admin), json=_create_body([group.id]))
    assert created.status_code == 201
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://gitlab.example.test/a/b.git"
        )
        assert await resolve_status_publisher(session, project.id) is not None
        # A connection stored while on is not used once the switch is off.
        monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "false")
        assert await resolve_status_publisher(session, project.id) is None


# -- who may manage -------------------------------------------------------


@pytest.mark.usefixtures("enabled", "host")
async def test_only_a_super_admin_reaches_the_routes(client) -> None:
    _, group, _, _, group_admin = await _seed(client)
    for method, path in ROUTES[:-2]:
        response = await client.request(
            method, path, headers=_bearer(group_admin), json=_create_body([group.id])
        )
        assert response.status_code == 404, (method, path)
    assert (await client.get(BASE)).status_code == 401


# -- lifecycle and secrets -----------------------------------------------


@pytest.mark.usefixtures("enabled")
async def test_lifecycle_create_rotate_delete_recreate(client, host, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    _, group, other, admin, _ = await _seed(client)
    headers = _bearer(admin)
    with capture_logs() as logs:
        created = await client.post(BASE, headers=headers, json=_create_body([group.id]))
        assert created.status_code == 201, created.text
        body = created.json()
        connection_id = body["id"]
        assert body["base_url"] == "https://gitlab.example.test"
        assert body["api_base_url"] == "https://gitlab.example.test/api/v4"
        assert body["token_user_id"] == "4021"
        assert body["token_username"] == "probe-owner"
        assert body["group_ids"] == [str(group.id)]
        assert "token" not in {
            k for k in body if k not in ("token_user_id", "token_username", "token_rotated_at")
        }
        assert host["screened"] == ["gitlab.example.test"]
        first_rotated = body["token_rotated_at"]

        listed = await client.get(BASE, headers=headers)
        one = await client.get(f"{BASE}/{connection_id}", headers=headers)
        assert listed.status_code == one.status_code == 200
        assert [c["id"] for c in listed.json()["items"]].count(connection_id) == 1

        moved = await client.patch(
            f"{BASE}/{connection_id}",
            headers=headers,
            json={"name": "renamed-" + connection_id[:6], "group_ids": [str(other.id)]},
        )
        assert moved.status_code == 200, moved.text
        assert moved.json()["group_ids"] == [str(other.id)]

        rotated = await client.put(
            f"{BASE}/{connection_id}/token", headers=headers, json={"token": TOKEN_B}
        )
        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["token_user_id"] == "5150"
        assert rotated.json()["token_rotated_at"] >= first_rotated

        refused = await client.put(
            f"{BASE}/{connection_id}/token", headers=headers, json={"token": REFUSED}
        )
        assert refused.status_code == 422
        still = await client.get(f"{BASE}/{connection_id}", headers=headers)
        assert still.json()["token_user_id"] == "5150"

        deleted = await client.delete(f"{BASE}/{connection_id}", headers=headers)
        assert deleted.status_code == 204
        assert (await client.get(f"{BASE}/{connection_id}", headers=headers)).status_code == 404
        assert (await client.delete(f"{BASE}/{connection_id}", headers=headers)).status_code == 404

        again = await client.post(
            BASE, headers=headers, json=_create_body([other.id], name=moved.json()["name"])
        )
        assert again.status_code == 201, again.text
        assert again.json()["id"] != connection_id

    texts = [
        created.text,
        listed.text,
        one.text,
        moved.text,
        rotated.text,
        refused.text,
        still.text,
        again.text,
    ]
    factory = await _factory(client)
    async with factory() as session:
        row = (
            await session.execute(
                select(VcsConnection).where(VcsConnection.id == uuid.UUID(again.json()["id"]))
            )
        ).scalar_one()
        ciphertext = row.token_encrypted
        audits = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.target_table.in_(("vcs_connections", "vcs_connection_groups"))
                    )
                )
            )
            .scalars()
            .all()
        )
    assert TOKEN_A not in ciphertext
    actions = {(a.target_table, a.action) for a in audits}
    assert ("vcs_connections", "create") in actions or ("vcs_connections", "insert") in actions
    assert any(a.target_table == "vcs_connection_groups" for a in audits)
    diffs = json.dumps([a.diff for a in audits], default=str)
    assert '"token_encrypted": "***"' in diffs
    for secret in (TOKEN_A, TOKEN_B, REFUSED, ciphertext):
        assert all(secret not in t for t in texts)
        assert secret not in diffs
        assert secret not in json.dumps(logs, default=str)
        assert secret not in caplog.text


@pytest.mark.usefixtures("enabled", "host")
async def test_a_refused_token_stores_nothing(client) -> None:
    _, group, _, admin, _ = await _seed(client)
    body = _create_body([group.id], token=REFUSED)
    response = await client.post(BASE, headers=_bearer(admin), json=body)
    assert response.status_code == 422
    assert REFUSED not in response.text
    factory = await _factory(client)
    async with factory() as session:
        found = (
            await session.execute(select(VcsConnection).where(VcsConnection.name == body["name"]))
        ).scalar_one_or_none()
    assert found is None


@pytest.mark.usefixtures("enabled", "host")
@pytest.mark.parametrize(
    "over",
    [
        {"base_url": "https://bot:glpat-x@gitlab.example.test"},
        {"base_url": "ftp://gitlab.example.test"},
        {"host_kind": "bitbucket"},
        {"api_base_url": "https://evil.example"},
        {"repo_full_name": "a/b"},
        {"name": " "},
        {"token": "   "},
    ],
)
async def test_bad_input_is_refused(client, over: dict[str, Any]) -> None:
    _, group, _, admin, _ = await _seed(client)
    response = await client.post(
        BASE, headers=_bearer(admin), json=_create_body([group.id], **over)
    )
    assert response.status_code == 422, response.text
    assert "glpat-x" not in response.text


@pytest.mark.usefixtures("enabled", "host")
async def test_conflicts(client) -> None:
    _, group, other, admin, _ = await _seed(client)
    headers = _bearer(admin)
    first = await client.post(BASE, headers=headers, json=_create_body([group.id]))
    assert first.status_code == 201
    same_group = await client.post(BASE, headers=headers, json=_create_body([group.id]))
    assert same_group.status_code == 409
    same_name = await client.post(
        BASE, headers=headers, json=_create_body([other.id], name=first.json()["name"])
    )
    assert same_name.status_code == 409
    other_host = await client.post(
        BASE,
        headers=headers,
        json=_create_body([group.id], base_url="https://gitlab2.example.test"),
    )
    assert other_host.status_code == 201
    second = await client.post(BASE, headers=headers, json=_create_body([other.id]))
    rebind = await client.patch(
        f"{BASE}/{second.json()['id']}", headers=headers, json={"group_ids": [str(group.id)]}
    )
    assert rebind.status_code == 409
    rename = await client.patch(
        f"{BASE}/{second.json()['id']}", headers=headers, json={"name": first.json()["name"]}
    )
    assert rename.status_code == 409
    unknown = await client.post(BASE, headers=headers, json=_create_body([uuid.uuid4()]))
    assert unknown.status_code == 422
    missing = await client.patch(f"{BASE}/{uuid.uuid4()}", headers=headers, json={"name": "x"})
    assert missing.status_code == 404
    missing_rotate = await client.put(
        f"{BASE}/{uuid.uuid4()}/token", headers=headers, json={"token": TOKEN_A}
    )
    assert missing_rotate.status_code == 404


# -- resolution -----------------------------------------------------------


async def _connection(client: AsyncClient, admin: User, group_ids: list[uuid.UUID], **over: Any):  # noqa: ANN202
    response = await client.post(BASE, headers=_bearer(admin), json=_create_body(group_ids, **over))
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.usefixtures("enabled", "host")
async def test_a_project_uses_a_connection_only_on_its_host(client) -> None:
    from services.vcs_connection_service import resolve_status_publisher

    _, group, other, admin, _ = await _seed(client)
    connection = await _connection(client, admin, [group.id])
    factory = await _factory(client)
    async with factory() as session:
        match = await make_project(
            session, team=group, git_url="git@gitlab.example.test:platform/sub/api.git"
        )
        elsewhere = await make_project(
            session, team=group, git_url="https://gitlab.other.test/platform/api.git"
        )
        unbound = await make_project(
            session, team=other, git_url="https://gitlab.example.test/platform/api.git"
        )
        no_url = await make_project(session, team=group, git_url=None)
        bad_path = await make_project(session, team=group, git_url="https://gitlab.example.test/x")

        resolved = await resolve_status_publisher(session, match.id)
        assert resolved is not None
        assert resolved.repo_full_name == "platform/sub/api"
        assert resolved.credential.token == TOKEN_A
        assert resolved.credential.source == "connection"
        assert str(resolved.credential.connection_id) == connection["id"]
        assert resolved.credential.token_user_id == "4021"
        assert resolved.credential.api_base_url == "https://gitlab.example.test/api/v4"
        for project in (elsewhere, unbound, no_url, bad_path):
            assert await resolve_status_publisher(session, project.id) is None
        assert await resolve_status_publisher(session, uuid.uuid4()) is None


@pytest.mark.usefixtures("enabled", "host")
async def test_the_nearest_group_wins_under_the_cascade(client, monkeypatch) -> None:
    from services.vcs_connection_service import resolve_status_publisher

    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        root = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=root)
        # Three levels, so the order of the ancestors (nearest first) matters.
        leaf = await make_team(session, organization=org, parent=child)
        admin = await make_user(session, is_superuser=True)
        project = await make_project(
            session, team=leaf, git_url="https://gitlab.example.test/platform/api.git"
        )
    root_conn = await _connection(client, admin, [root.id])
    async with factory() as session:
        resolved = await resolve_status_publisher(session, project.id)
        assert resolved is not None
        assert str(resolved.credential.connection_id) == root_conn["id"]
    child_conn = await _connection(client, admin, [child.id], token=TOKEN_B)
    async with factory() as session:
        resolved = await resolve_status_publisher(session, project.id)
        assert resolved is not None
        assert str(resolved.credential.connection_id) == child_conn["id"]
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    await client.delete(f"{BASE}/{child_conn['id']}", headers=_bearer(admin))
    async with factory() as session:
        assert await resolve_status_publisher(session, project.id) is None


@pytest.mark.usefixtures("enabled", "host")
async def test_an_undecryptable_or_refused_host_resolves_to_nothing(client, monkeypatch) -> None:
    from services import vcs_connection_service as svc

    _, group, _, admin, _ = await _seed(client)
    connection = await _connection(client, admin, [group.id])
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://gitlab.example.test/platform/api.git"
        )
        await session.execute(
            update(VcsConnection)
            .where(VcsConnection.id == uuid.UUID(connection["id"]))
            .values(token_encrypted="not-a-fernet-token")
        )
        await session.commit()
        assert await svc.resolve_status_publisher(session, project.id) is None

    from core.url_guard import CodeHostValidationError

    def refuse(name: str) -> None:
        raise CodeHostValidationError(f"code host {name!r} is not allowed")

    monkeypatch.setattr(svc, "screen_code_host", refuse)
    async with factory() as session:
        assert await svc.resolve_status_publisher(session, project.id) is None
    response = await client.post(BASE, headers=_bearer(admin), json=_create_body([]))
    assert response.status_code == 422
    assert "not allowed" in response.json()["detail"]


# -- app credentials (D4-7) ----------------------------------------------


async def _app_credential(session, team, user) -> GitHubAppCredential:  # noqa: ANN001
    from core.crypto import encrypt_secret

    row = GitHubAppCredential(
        team_id=team.id,
        app_id=str(uuid.uuid4().int % 10**8),
        private_key_encrypted=encrypt_secret("-----BEGIN KEY-----x"),
        created_by_user_id=user.id,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


@pytest.mark.usefixtures("enabled", "host")
async def test_the_app_switch_lifecycle(client) -> None:
    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        credential = await _app_credential(session, group, admin)
        assert credential.post_commit_statuses is False
    url = f"/v1/admin/github-app-credentials/{credential.id}/commit-statuses"

    on = await client.put(url, headers=_bearer(admin), json={"enabled": True})
    assert on.status_code == 200, on.text
    assert on.json() == {"credential_id": str(credential.id), "post_commit_statuses": True}

    async with factory() as session:
        row = await session.get(GitHubAppCredential, credential.id)
        assert row is not None and row.post_commit_statuses is True
        # A key change on the same row turns the permission off (revision 1).
        from core.crypto import encrypt_secret

        row.private_key_encrypted = encrypt_secret("-----BEGIN KEY-----y")
        await session.commit()
        await session.refresh(row)
        assert row.post_commit_statuses is False

    assert (
        await client.put(url, headers=_bearer(admin), json={"enabled": True})
    ).status_code == 200
    async with factory() as session:
        row = await session.get(GitHubAppCredential, credential.id)
        assert row is not None
        row.app_slug = "renamed"  # metadata only: the permission stays
        await session.commit()
        await session.refresh(row)
        assert row.post_commit_statuses is True
        from datetime import UTC, datetime

        row.revoked_at = datetime.now(tz=UTC)
        await session.commit()
        await session.refresh(row)
        assert row.post_commit_statuses is False
        # Re-registering is a new row, which starts off.
        fresh = await _app_credential(session, group, admin)
        assert fresh.post_commit_statuses is False

    revoked = await client.put(url, headers=_bearer(admin), json={"enabled": True})
    assert revoked.status_code == 404
    off = await client.put(
        f"/v1/admin/github-app-credentials/{fresh.id}/commit-statuses",
        headers=_bearer(admin),
        json={"enabled": False},
    )
    assert off.json()["post_commit_statuses"] is False


@pytest.mark.usefixtures("enabled", "host")
async def test_an_allowed_app_installation_comes_first(client, monkeypatch) -> None:
    from services import github_app_service
    from services.vcs_connection_service import resolve_status_publisher

    minted: list[tuple[uuid.UUID, str]] = []

    async def fake_mint(session, credential_id, installation_id, *, http_client=None):  # noqa: ANN001, ANN202, ARG001
        minted.append((credential_id, installation_id))
        return {"token": "ghs-installation-token", "expires_at": "2026-12-19T00:00:00Z"}

    monkeypatch.setattr(github_app_service, "mint_installation_token", fake_mint)
    _, group, _, admin, _ = await _seed(client)
    await _connection(client, admin, [group.id], host_kind="github", base_url="https://github.com")
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://github.com/acme/widgets.git"
        )
        credential = await _app_credential(session, group, admin)
        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="777",
                repository_full_name="Acme/Widgets",
                project_id=project.id,
            )
        )
        await session.commit()

        before = await resolve_status_publisher(session, project.id)
        assert before is not None and before.credential.source == "connection"
        assert before.credential.api_base_url == "https://api.github.com"

    await client.put(
        f"/v1/admin/github-app-credentials/{credential.id}/commit-statuses",
        headers=_bearer(admin),
        json={"enabled": True},
    )
    async with factory() as session:
        after = await resolve_status_publisher(session, project.id)
        assert after is not None
        assert after.credential.source == "app_installation"
        assert after.credential.token == "ghs-installation-token"
        assert after.repo_full_name == "acme/widgets"
        assert minted == [(credential.id, "777")]


@pytest.mark.usefixtures("enabled", "host")
async def test_an_app_installation_must_cover_the_repository(client, monkeypatch) -> None:
    from services import github_app_service
    from services.github_app_service import GitHubAppTokenError
    from services.vcs_connection_service import resolve_status_publisher

    async def failing_mint(*_: Any, **__: Any) -> dict[str, str]:
        raise GitHubAppTokenError("exchange failed")

    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://github.com/acme/widgets.git"
        )
        credential = await _app_credential(session, group, admin)
        credential.post_commit_statuses = True
        session.add_all(
            [
                GitHubAppInstallation(
                    credential_id=credential.id,
                    installation_id="1",
                    repository_full_name="acme/other",
                    project_id=project.id,
                ),
                GitHubAppInstallation(
                    credential_id=credential.id,
                    installation_id="2",
                    account_login="someone-else",
                    project_id=project.id,
                ),
            ]
        )
        await session.commit()
        assert await resolve_status_publisher(session, project.id) is None

        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="3",
                account_login="ACME",
                project_id=project.id,
            )
        )
        await session.commit()
        monkeypatch.setattr(github_app_service, "mint_installation_token", failing_mint)
        assert await resolve_status_publisher(session, project.id) is None

        monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.test/api/v3")
        assert await resolve_status_publisher(session, project.id) is None
        monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.test/odd")
        assert await resolve_status_publisher(session, project.id) is None
