# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code host connections: routes, lifecycle, secrets and resolution (unit 4-07).

The host is never contacted: ``integrations.vcs.base.httpx.AsyncClient`` is
replaced by a client on an ``httpx.MockTransport`` that answers ``GET /user``
with the recorded user of the token, and DNS screening is replaced by a
recorder (the screen itself is unit-tested with address literals).
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text, update
from structlog.testing import capture_logs

from core.security import create_access_token
from models import (
    AuditLog,
    GitHubAppCredential,
    GitHubAppInstallation,
    User,
    VcsConnection,
    VcsConnectionGroup,
)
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
#: What the fake DNS screen answers (TEST-NET-3, never routed).
ADDRESS = "203.0.113.10"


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


@pytest.fixture(autouse=True)
async def _leave_no_connection(client: AsyncClient) -> AsyncIterator[None]:
    """Delete the connections the test stored. A registered connection tells
    every scan in the database what kind of host its address is."""
    factory = await _factory(client)
    async with factory() as session:
        before = set((await session.execute(select(VcsConnection.id))).scalars())
    yield
    async with factory() as session:
        stored = set((await session.execute(select(VcsConnection.id))).scalars())
        await session.execute(delete(VcsConnection).where(VcsConnection.id.in_(stored - before)))
        await session.commit()


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    """A fake code host behind the adapters' own client construction."""
    seen: dict[str, list[Any]] = {"requests": [], "screened": []}
    real = httpx.AsyncClient
    # The proxy branch is unit-tested; here the pinned branch always applies.
    for name in (
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)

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

    def pinned(*, host: str, address: str, timeout: float) -> httpx.AsyncClient:
        # The pinned transport itself is unit-tested; here the address the
        # adapter would dial is recorded.
        seen.setdefault("dialled", []).append((host, address))
        return real(transport=httpx.MockTransport(handle), timeout=timeout, trust_env=False)

    def screen(name: str) -> str:
        seen["screened"].append(name)
        return ADDRESS

    monkeypatch.setattr("integrations.vcs.base.httpx.AsyncClient", factory)
    monkeypatch.setattr("integrations.vcs.base.pinned_client", pinned)
    monkeypatch.setattr("integrations.vcs.base.screen_code_host", screen)
    monkeypatch.setattr("services.vcs_connection_service.screen_code_host", screen)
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


def _create_body(group_ids: list[uuid.UUID] | None, **over: Any) -> dict[str, Any]:
    """A create request; ``group_ids=None`` leaves the short form out."""
    body: dict[str, Any] = {
        "host_kind": "gitlab",
        "name": f"gl-{uuid.uuid4().hex[:8]}",
        "base_url": "https://gitlab.example.test/",
        "token": TOKEN_A,
    }
    if group_ids is not None:
        body["group_ids"] = [str(g) for g in group_ids]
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
    ("GET", "/v1/admin/github-app-credentials/commit-statuses"),
    ("GET", f"/v1/projects/{uuid.uuid4()}/status-publisher"),
    ("PUT", BASE),
    ("GET", f"{BASE}/"),
]


@pytest.mark.parametrize(("method", "path"), ROUTES)
async def test_switched_off_every_route_is_absent(
    client, monkeypatch, method: str, path: str
) -> None:
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "false")
    _, _, _, admin, _ = await _seed(client)
    for headers in (_bearer(admin), {}):
        response = await client.request(method, path, headers=headers, json={"enabled": True})
        assert response.status_code == 404, (method, path, response.status_code)


async def test_switched_off_the_document_has_no_connection_routes(app, monkeypatch) -> None:
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "false")
    off = app.openapi()
    assert not [p for p in off["paths"] if "vcs-connections" in p or "commit-statuses" in p]
    assert "post_commit_statuses" not in json.dumps(off)
    monkeypatch.delenv("VCS_CONNECTIONS_ENABLED")
    on = app.openapi()
    assert f"{BASE}/{{connection_id}}/token" in on["paths"]
    assert "/v1/admin/github-app-credentials/{credential_id}/commit-statuses" in on["paths"]
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "")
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
    admin_routes = [r for r in ROUTES[:-2] if r[1].startswith("/v1/admin")]
    for method, path in admin_routes:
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
        # Resolved once; the adapter re-screens the address literal without
        # DNS and dials it.
        assert host["screened"] == ["gitlab.example.test", ADDRESS]
        assert host["dialled"] == [("gitlab.example.test", ADDRESS)]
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
    assert ("vcs_connections", "create") in actions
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


async def _connection(
    client: AsyncClient, admin: User, group_ids: list[uuid.UUID] | None, **over: Any
):  # noqa: ANN202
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
    assert on.json() == {
        "credential_id": str(credential.id),
        "post_commit_statuses": True,
        "commit_status_namespaces": [],
    }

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
        # Account-wide: served only under a listed namespace (PR #861 review).
        credential.commit_status_namespaces = ["acme"]
        await session.commit()
        monkeypatch.setattr(github_app_service, "mint_installation_token", failing_mint)
        assert await resolve_status_publisher(session, project.id) is None

        monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.test/api/v3")
        assert await resolve_status_publisher(session, project.id) is None
        monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.test/odd")
        assert await resolve_status_publisher(session, project.id) is None


# -- repository scope (PR #861 review, item 1) ------------------------------


async def _projects(client: AsyncClient, team: Any, *paths: str) -> list[Any]:
    factory = await _factory(client)
    async with factory() as session:
        return [
            await make_project(
                session, team=team, git_url=f"https://gitlab.example.test/{path}.git"
            )
            for path in paths
        ]


async def _resolves(client: AsyncClient, project: Any) -> bool:
    from services.vcs_connection_service import resolve_status_publisher

    factory = await _factory(client)
    async with factory() as session:
        return await resolve_status_publisher(session, project.id) is not None


@pytest.mark.usefixtures("enabled", "host")
async def test_a_namespace_list_limits_the_repositories_a_binding_serves(client) -> None:
    _, group, _, admin, _ = await _seed(client)
    created = await client.post(
        BASE,
        headers=_bearer(admin),
        json=_create_body(
            None,
            bindings=[{"group_id": str(group.id), "allowed_namespaces": ["team-a"]}],
        ),
    )
    assert created.status_code == 201, created.text
    assert created.json()["bindings"] == [
        {"group_id": str(group.id), "allowed_namespaces": ["team-a"]}
    ]
    own, nested, cased, other_team, prefix_trick, exact_name = await _projects(
        client,
        group,
        "team-a/api",
        "team-a/sub/api",
        "TEAM-A/Api",
        "team-b/api",
        "team-ab/api",
        "team-a-tools/api",
    )
    assert await _resolves(client, own)
    assert await _resolves(client, nested)
    assert await _resolves(client, cased)
    # Another team's repository on the same host, reached by pointing git_url
    # at it, is refused; so is a name that only starts with the namespace.
    assert not await _resolves(client, other_team)
    assert not await _resolves(client, prefix_trick)
    assert not await _resolves(client, exact_name)

    # An empty list keeps the behaviour before the review: every repository.
    widened = await client.patch(
        f"{BASE}/{created.json()['id']}",
        headers=_bearer(admin),
        json={"bindings": [{"group_id": str(group.id), "allowed_namespaces": []}]},
    )
    assert widened.status_code == 200, widened.text
    assert widened.json()["bindings"][0]["allowed_namespaces"] == []
    assert await _resolves(client, other_team)
    assert await _resolves(client, prefix_trick)

    factory = await _factory(client)
    async with factory() as session:
        binding_id = (
            await session.execute(
                select(VcsConnectionGroup.id).where(
                    VcsConnectionGroup.connection_id == uuid.UUID(created.json()["id"])
                )
            )
        ).scalar_one()
        audits = (
            (
                await session.execute(
                    select(AuditLog)
                    .where(AuditLog.target_table == "vcs_connection_groups")
                    .where(AuditLog.target_id == str(binding_id))
                )
            )
            .scalars()
            .all()
        )
    # The narrowing (on create) and the widening are both on the record.
    by_action = {a.action: a.diff for a in audits}
    assert by_action["create"]["allowed_namespaces"] == ["team-a"]
    assert by_action["update"]["allowed_namespaces"] == []


@pytest.mark.usefixtures("enabled", "host")
async def test_the_nearest_binding_for_the_host_is_not_widened_by_a_parent(
    client, monkeypatch
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        root = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=root)
        admin = await make_user(session, is_superuser=True)
    await _connection(client, admin, [root.id])
    await _connection(
        client,
        admin,
        None,
        token=TOKEN_B,
        bindings=[{"group_id": str(child.id), "allowed_namespaces": ["team-a"]}],
    )
    inside, outside = await _projects(client, child, "team-a/api", "team-b/api")
    assert await _resolves(client, inside)
    assert not await _resolves(client, outside)


@pytest.mark.usefixtures("enabled", "host")
@pytest.mark.parametrize(
    "child_base_url",
    ["https://gitlab.example.test/gitlab/", "https://gitlab.example.test:8443/"],
)
async def test_a_bound_host_with_another_address_does_not_fall_back_to_a_parent(
    client, monkeypatch, child_base_url: str
) -> None:
    """The child's binding names the host but not this port or path prefix:
    it still decides, so the parent's unlimited binding is not used."""
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        root = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=root)
        admin = await make_user(session, is_superuser=True)
    await _connection(client, admin, [root.id])
    await _connection(
        client,
        admin,
        None,
        token=TOKEN_B,
        base_url=child_base_url,
        bindings=[{"group_id": str(child.id), "allowed_namespaces": ["team-a"]}],
    )
    (in_child,) = await _projects(client, child, "team-b/api")
    (in_root,) = await _projects(client, root, "team-b/api")
    assert not await _resolves(client, in_child)
    # The parent's own projects are unaffected.
    assert await _resolves(client, in_root)


@pytest.mark.usefixtures("enabled", "host")
@pytest.mark.parametrize(
    "bindings",
    [
        [{"allowed_namespaces": ["team-a"]}],
        [{"allowed_namespaces": ["../team-a"]}],
        [{"allowed_namespaces": ["team-a//api"]}],
        [{"allowed_namespaces": [" "]}],
        [{"allowed_namespaces": ["a/b/c/d/e/f/g/h/i"]}],
        [{"allowed_namespaces": [f"ns{i}" for i in range(101)]}],
        [{"allowed_namespaces": []}, {"allowed_namespaces": []}],
    ],
)
async def test_bad_namespace_lists_are_refused(client, bindings: list[dict[str, Any]]) -> None:
    _, group, _, admin, _ = await _seed(client)
    body = _create_body(None, bindings=[dict(b, group_id=str(group.id)) for b in bindings])
    if "allowed_namespaces" in bindings[0] and bindings[0]["allowed_namespaces"] == ["team-a"]:
        body["group_ids"] = [str(group.id)]  # both forms at once
    response = await client.post(BASE, headers=_bearer(admin), json=body)
    assert response.status_code == 422, response.text


# -- one connection per host (item 3) ----------------------------------------


@pytest.mark.usefixtures("enabled", "host")
async def test_a_group_has_one_connection_per_host(client) -> None:
    _, group, other, admin, _ = await _seed(client)
    headers = _bearer(admin)
    await _connection(client, admin, [group.id])
    for base_url in (
        "https://gitlab.example.test/prefix",
        "https://gitlab.example.test:8443",
        "http://gitlab.example.test",
    ):
        same_host = await client.post(
            BASE, headers=headers, json=_create_body([group.id], base_url=base_url, token=TOKEN_B)
        )
        assert same_host.status_code == 409, (base_url, same_host.text)
    elsewhere = await _connection(client, admin, [other.id], base_url="http://gitlab.example.test")
    moved = await client.patch(
        f"{BASE}/{elsewhere['id']}", headers=headers, json={"group_ids": [str(group.id)]}
    )
    assert moved.status_code == 409


@pytest.mark.usefixtures("enabled", "host")
@pytest.mark.parametrize(
    ("env", "code"), [("dev", 201), ("test", 201), ("staging", 422), ("prod", 422)]
)
async def test_http_base_urls_only_in_dev_and_test(
    client, monkeypatch, env: str, code: int
) -> None:
    _, group, _, admin, _ = await _seed(client)
    monkeypatch.setenv("APP_ENV", env)
    response = await client.post(
        BASE,
        headers=_bearer(admin),
        json=_create_body([group.id], base_url="http://gitlab.example.test"),
    )
    assert response.status_code == code, response.text


# -- app installations covering an account (item 1) ----------------------------


@pytest.mark.usefixtures("enabled", "host")
async def test_an_account_wide_installation_serves_only_listed_repositories(
    client, monkeypatch
) -> None:
    from services import github_app_service
    from services.vcs_connection_service import resolve_status_publisher

    minted: list[str] = []

    async def fake_mint(session, credential_id, installation_id, *, http_client=None):  # noqa: ANN001, ANN202, ARG001
        minted.append(installation_id)
        return {"token": "ghs-installation-token", "expires_at": "2026-12-19T00:00:00Z"}

    monkeypatch.setattr(github_app_service, "mint_installation_token", fake_mint)
    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://github.com/acme/payments.git"
        )
        credential = await _app_credential(session, group, admin)
        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="900",
                account_login="acme",
                project_id=project.id,
            )
        )
        await session.commit()
    url = f"/v1/admin/github-app-credentials/{credential.id}/commit-statuses"
    assert (
        await client.put(url, headers=_bearer(admin), json={"enabled": True})
    ).status_code == 200

    async def resolved() -> Any:
        async with factory() as session:
            return await resolve_status_publisher(session, project.id)

    # The whole account is not a scope anybody looked at: refused.
    assert await resolved() is None
    assert minted == []

    # A namespace that only starts like the owner does not cover it.
    narrow = await client.put(
        url, headers=_bearer(admin), json={"enabled": True, "namespaces": ["acm", "acme/pay"]}
    )
    assert narrow.json()["commit_status_namespaces"] == ["acm", "acme/pay"]
    assert await resolved() is None

    listed = await client.put(
        url, headers=_bearer(admin), json={"enabled": True, "namespaces": ["ACME/payments"]}
    )
    assert listed.status_code == 200
    first = await resolved()
    assert first is not None and first.repo_full_name == "acme/payments"
    assert minted == ["900"]

    # Back to no namespaces; the repository list of the installation (a
    # repository linked to it by name) serves instead.
    await client.put(url, headers=_bearer(admin), json={"enabled": True, "namespaces": []})
    assert await resolved() is None
    async with factory() as session:
        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="900",
                repository_full_name="acme/payments",
            )
        )
        await session.commit()
    assert await resolved() is not None

    # Omitting namespaces keeps the stored list.
    kept = await client.put(url, headers=_bearer(admin), json={"enabled": True})
    assert kept.json()["commit_status_namespaces"] == []
    bad = await client.put(
        url, headers=_bearer(admin), json={"enabled": True, "namespaces": ["../x"]}
    )
    assert bad.status_code == 422

    async with factory() as session:
        audits = (
            (
                await session.execute(
                    select(AuditLog)
                    .where(AuditLog.target_table == "github_app_credentials")
                    .where(AuditLog.action == "update")
                )
            )
            .scalars()
            .all()
        )
    assert "commit_status_namespaces" in json.dumps([a.diff for a in audits], default=str)


# -- the pinned address reaches the adapter (item 2) --------------------------


@pytest.mark.usefixtures("enabled")
async def test_resolution_hands_the_screened_address_to_the_adapter(client, host) -> None:
    from integrations.vcs import adapter_for
    from services.vcs_connection_service import resolve_status_publisher

    _, group, _, admin, _ = await _seed(client)
    await _connection(client, admin, [group.id])
    (project,) = await _projects(client, group, "team-a/api")
    host["screened"].clear()
    host["dialled"].clear()
    factory = await _factory(client)
    async with factory() as session:
        resolved = await resolve_status_publisher(session, project.id)
    assert resolved is not None
    assert resolved.credential.pinned_address == ADDRESS
    async with adapter_for(resolved.credential) as adapter:
        await adapter.get_token_user()
    # One DNS screen of the name; the adapter screens the literal and dials it.
    assert host["screened"] == ["gitlab.example.test", ADDRESS]
    assert host["dialled"] == [("gitlab.example.test", ADDRESS)]


# -- the app credential switch (item 7) --------------------------------------


@pytest.mark.usefixtures("enabled", "host")
@pytest.mark.parametrize("change", ["private_key_encrypted", "app_id", "revoked_at", "app_slug"])
async def test_each_key_change_turns_the_app_switch_off(client, change: str) -> None:
    from datetime import UTC, datetime

    from core.crypto import encrypt_secret

    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        credential = await _app_credential(session, group, admin)
        credential.post_commit_statuses = True
        await session.commit()
        values = {
            "private_key_encrypted": encrypt_secret("-----BEGIN KEY-----rotated"),
            "app_id": "424242",
            "revoked_at": datetime.now(tz=UTC),
            "app_slug": "metadata-only",
        }
        setattr(credential, change, values[change])
        await session.commit()
        await session.refresh(credential)
        # Metadata is the control: only the key, the app and revocation reset.
        assert credential.post_commit_statuses is (change == "app_slug"), change


# -- the screens' reads (4-18) --------------------------------------------


async def _publisher(client: AsyncClient, user: User, project: Any) -> dict[str, Any]:
    response = await client.get(
        f"/v1/projects/{project.id}/status-publisher", headers=_bearer(user)
    )
    assert response.status_code == 200, response.text
    for secret in (TOKEN_A, TOKEN_B):
        assert secret not in response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.mark.usefixtures("enabled")
async def test_the_project_preview_says_which_connection_would_post_or_why_not(
    client, host
) -> None:
    _, group, other, admin, group_admin = await _seed(client)
    connection = await _connection(
        client,
        admin,
        None,
        bindings=[{"group_id": str(group.id), "allowed_namespaces": ["team-a"]}],
    )
    factory = await _factory(client)
    async with factory() as session:
        outsider = await make_user(session)
        await make_membership(session, user=outsider, team=other, role="developer")
        covered, outside, elsewhere, no_url, unbound = [
            await make_project(session, team=team, git_url=url)
            for team, url in (
                (group, "https://gitlab.example.test/team-a/api.git"),
                (group, "https://gitlab.example.test/team-b/api.git"),
                (group, "https://gitlab.other.test/team-a/api.git"),
                (group, None),
                (other, "https://gitlab.example.test/team-a/api.git"),
            )
        ]
    requests_before = len(host["requests"])

    body = await _publisher(client, group_admin, covered)
    assert body == {
        "would_post": True,
        "source": "connection",
        "reason": None,
        "repo_full_name": "team-a/api",
        "host_kind": "gitlab",
        "base_url": connection["base_url"],
        "name": connection["name"],
        "posting_account": "probe-owner",
    }
    for project, reason in (
        (outside, "namespace_not_allowed"),
        (elsewhere, "host_mismatch"),
        (no_url, "no_git_url"),
    ):
        answer = await _publisher(client, group_admin, project)
        assert (answer["source"], answer["reason"], answer["name"]) == (None, reason, None)
    assert (await _publisher(client, admin, unbound))["reason"] == "no_binding"

    # Configuration only: the host is not contacted to answer.
    assert len(host["requests"]) == requests_before

    refused = await client.get(
        f"/v1/projects/{covered.id}/status-publisher", headers=_bearer(outsider)
    )
    assert refused.status_code == 403
    missing = await client.get(
        f"/v1/projects/{uuid.uuid4()}/status-publisher", headers=_bearer(admin)
    )
    assert missing.status_code == 404


@pytest.mark.usefixtures("enabled", "host")
async def test_the_admin_list_of_app_credentials_and_the_app_preview(client, monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_API_URL", "https://api.github.com")
    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        credential = await _app_credential(session, group, admin)
        project = await make_project(session, team=group, git_url="https://github.com/acme/api.git")
        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="4242",
                project_id=project.id,
                repository_full_name="acme/api",
            )
        )
        await session.commit()

    def row(response: httpx.Response) -> dict[str, Any]:
        assert response.status_code == 200, response.text
        assert "private_key" not in response.text
        items: list[dict[str, Any]] = response.json()["items"]
        return next(i for i in items if i["credential_id"] == str(credential.id))

    url = "/v1/admin/github-app-credentials/commit-statuses"
    off = row(await client.get(url, headers=_bearer(admin)))
    assert (off["post_commit_statuses"], off["group_name"]) == (False, group.name)
    assert (await _publisher(client, admin, project))["source"] is None

    on = await client.put(
        f"/v1/admin/github-app-credentials/{credential.id}/commit-statuses",
        headers=_bearer(admin),
        json={"enabled": True, "namespaces": ["acme"]},
    )
    assert on.status_code == 200
    listed = row(await client.get(url, headers=_bearer(admin)))
    assert listed["post_commit_statuses"] is True
    assert listed["commit_status_namespaces"] == ["acme"]
    preview = await _publisher(client, admin, project)
    assert (preview["source"], preview["repo_full_name"]) == ("app_installation", "acme/api")
    assert preview["posting_account"] is None


@pytest.mark.usefixtures("enabled", "host")
async def test_a_viewer_learns_only_whether_and_why_a_status_would_post(
    client, monkeypatch
) -> None:
    """A connection is a credential surface, which the viewer grade does not see."""
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        root = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=root)
        admin = await make_user(session, is_superuser=True)
        viewer, developer, inherited, promoted = [await make_user(session) for _ in range(4)]
        for user, team, role in (
            (viewer, child, "viewer"),
            (developer, child, "developer"),
            # A viewer of the parent stays a viewer below it.
            (inherited, root, "viewer"),
            # The nearest membership decides, and another group's role does not count.
            (promoted, child, "viewer"),
            (promoted, root, "group_admin"),
        ):
            await make_membership(session, user=user, team=team, role=role)
        posting = await make_project(
            session, team=child, git_url="https://gitlab.example.test/a/api.git"
        )
        silent = await make_project(
            session, team=child, git_url="https://gitlab.other.test/a/api.git"
        )
    connection = await _connection(client, admin, [child.id])

    for user in (viewer, inherited, promoted):
        assert await _publisher(client, user, posting) == {"would_post": True, "reason": None}
        assert await _publisher(client, user, silent) == {
            "would_post": False,
            "reason": "host_mismatch",
        }

    body = await _publisher(client, developer, posting)
    assert (body["would_post"], body["source"]) == (True, "connection")
    assert body["name"] == connection["name"]
    assert body["base_url"] == connection["base_url"]
    assert body["posting_account"] == "probe-owner"
    assert (await _publisher(client, developer, silent))["name"] is None


# -- the target is chosen without the host; its credential opens later -------


@pytest.mark.usefixtures("enabled", "host")
async def test_an_app_target_survives_a_failed_token_mint(client, monkeypatch) -> None:
    """Choosing the target mints nothing; a mint that fails raises
    ``PublisherUnavailable`` and leaves the target as it was, so the next
    attempt mints again instead of losing the target (or falling back to
    another credential)."""
    from services import github_app_service
    from services.github_app_service import GitHubAppTokenError
    from services.vcs_connection_service import PublisherUnavailable, resolve_status_target

    minted: list[str] = []
    failures = [GitHubAppTokenError("github answered 502")]

    async def flaky_mint(session, credential_id, installation_id, *, http_client=None):  # noqa: ANN001, ANN202, ARG001
        minted.append(installation_id)
        if failures:
            raise failures.pop()
        return {"token": "ghs-installation-token", "expires_at": "2026-12-19T00:00:00Z"}

    monkeypatch.setattr(github_app_service, "mint_installation_token", flaky_mint)
    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://github.com/acme/payments.git"
        )
        credential = await _app_credential(session, group, admin)
        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="901",
                repository_full_name="acme/payments",
                project_id=project.id,
            )
        )
        await session.commit()
    url = f"/v1/admin/github-app-credentials/{credential.id}/commit-statuses"
    assert (
        await client.put(url, headers=_bearer(admin), json={"enabled": True})
    ).status_code == 200

    async with factory() as session:
        target = await resolve_status_target(session, project.id)
        assert target is not None
        assert minted == []
        assert (target.source, target.app_credential_id, target.repo_full_name) == (
            "app_installation",
            credential.id,
            "acme/payments",
        )
        with pytest.raises(PublisherUnavailable) as refused:
            await target.open(session)
        assert refused.value.reason == "credential_unavailable"
        opened = await target.open(session)
        assert opened.credential.token == "ghs-installation-token"
        assert opened.app_credential_id == credential.id
    assert minted == ["901", "901"]


@pytest.mark.usefixtures("enabled")
async def test_a_connection_target_screens_its_host_only_when_opened(client, host) -> None:
    from services.vcs_connection_service import resolve_status_target

    _, group, _, admin, _ = await _seed(client)
    await _connection(client, admin, [group.id])
    (project,) = await _projects(client, group, "team-a/api")
    host["screened"].clear()
    factory = await _factory(client)
    async with factory() as session:
        target = await resolve_status_target(session, project.id)
        assert target is not None and target.source == "connection"
        assert host["screened"] == []
        opened = await target.open(session)
    assert opened.credential.pinned_address == ADDRESS
    assert host["screened"] == ["gitlab.example.test"]
    assert opened.credential.connection_id == target.connection_id


async def _app_target_for(client, monkeypatch, *, pem: str | None = None):  # noqa: ANN001, ANN202
    _, group, _, admin, _ = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        project = await make_project(
            session, team=group, git_url="https://github.com/acme/payments.git"
        )
        credential = await _app_credential(session, group, admin)
        if pem is not None:
            from core.crypto import encrypt_secret

            credential.private_key_encrypted = encrypt_secret(pem)
        session.add(
            GitHubAppInstallation(
                credential_id=credential.id,
                installation_id="902",
                repository_full_name="acme/payments",
                project_id=project.id,
            )
        )
        await session.commit()
    url = f"/v1/admin/github-app-credentials/{credential.id}/commit-statuses"
    assert (
        await client.put(url, headers=_bearer(admin), json={"enabled": True})
    ).status_code == 200
    return factory, project


@pytest.mark.usefixtures("enabled", "host")
@pytest.mark.parametrize("error", ["encryption", "jwt", "value"])
async def test_a_mint_that_cannot_build_its_key_is_credential_unavailable(
    client, monkeypatch, error: str
) -> None:
    """Errors raised before the token request is sent (the encryption key,
    the JWT signer) are a failed attempt like a refused mint, not a 500
    that leaves the verdict unknown."""
    import jwt

    from core.crypto import SecretEncryptionError
    from services import github_app_service
    from services.vcs_connection_service import PublisherUnavailable, resolve_status_target

    raised = {
        "encryption": SecretEncryptionError("GITHUB_APP_ENCRYPTION_KEY entry 1 is not valid"),
        "jwt": jwt.InvalidKeyError("not a key"),
        "value": ValueError("Could not deserialize key data"),
    }[error]

    async def failing_mint(session, credential_id, installation_id, *, http_client=None):  # noqa: ANN001, ANN202, ARG001
        raise raised

    monkeypatch.setattr(github_app_service, "mint_installation_token", failing_mint)
    factory, project = await _app_target_for(client, monkeypatch)
    async with factory() as session:
        target = await resolve_status_target(session, project.id)
        assert target is not None
        with pytest.raises(PublisherUnavailable) as refused:
            await target.open(session)
    assert refused.value.reason == "credential_unavailable"
    assert refused.value.__cause__ is raised


@pytest.mark.usefixtures("enabled", "host")
async def test_a_real_mint_with_a_bad_private_key_is_credential_unavailable(
    client, monkeypatch
) -> None:
    """Through the real mint: a stored key that is not a PEM makes the JWT
    signer raise before anything is sent."""
    from services.vcs_connection_service import PublisherUnavailable, resolve_status_target

    factory, project = await _app_target_for(client, monkeypatch, pem="-----BEGIN KEY-----x")
    async with factory() as session:
        target = await resolve_status_target(session, project.id)
        assert target is not None
        with pytest.raises(PublisherUnavailable) as refused:
            await target.open(session)
    assert refused.value.reason == "credential_unavailable"


@pytest.mark.usefixtures("enabled", "host")
async def test_a_real_mint_with_a_malformed_encryption_key_is_credential_unavailable(
    client, monkeypatch
) -> None:
    """Through the real mint: an encryption key that does not parse raises
    ``SecretEncryptionError`` from ``decrypt_secret``."""
    from services.vcs_connection_service import PublisherUnavailable, resolve_status_target

    factory, project = await _app_target_for(client, monkeypatch)
    monkeypatch.setenv("GITHUB_APP_ENCRYPTION_KEY", "not-a-fernet-key")
    async with factory() as session:
        target = await resolve_status_target(session, project.id)
        assert target is not None
        with pytest.raises(PublisherUnavailable) as refused:
            await target.open(session)
    assert refused.value.reason == "credential_unavailable"
    assert type(refused.value.__cause__).__name__ == "SecretEncryptionError"


@pytest.mark.usefixtures("enabled")
async def test_a_token_that_cannot_be_stored_is_not_sent_to_the_host(
    client, host, monkeypatch
) -> None:
    """Create and rotate both end before the host call when the encryption key
    cannot be used, and the stored connection keeps its token."""
    _, group, _, admin, _ = await _seed(client)
    created = await client.post(BASE, headers=_bearer(admin), json=_create_body([group.id]))
    assert created.status_code == 201, created.text
    assert host["requests"], "the host confirms a token that can be stored"
    before = len(host["requests"])

    monkeypatch.setenv("GITHUB_APP_ENCRYPTION_KEY", "not-a-fernet-key")
    refused = [
        await client.post(BASE, headers=_bearer(admin), json=_create_body([group.id])),
        await client.put(
            f"{BASE}/{created.json()['id']}/token", headers=_bearer(admin), json={"token": TOKEN_B}
        ),
    ]
    for response in refused:
        assert response.status_code == 422, response.text
        assert "GITHUB_APP_ENCRYPTION_KEY" in response.json()["detail"]
    assert len(host["requests"]) == before
    kept = await client.get(f"{BASE}/{created.json()['id']}", headers=_bearer(admin))
    assert kept.json()["token_user_id"] == created.json()["token_user_id"]


# -- the account name in the audit trail ------------------------------------


async def test_the_account_name_is_hashed_on_create_change_and_delete(
    client, host, enabled, monkeypatch  # noqa: ARG001
) -> None:
    _, group, _, admin, _ = await _seed(client)
    first = f"first-{uuid.uuid4().hex}"
    second = f"second-{uuid.uuid4().hex}"
    monkeypatch.setitem(USERS, TOKEN_A, {"id": 4021, "username": first})
    monkeypatch.setitem(USERS, TOKEN_B, {"id": 5150, "username": second})

    created = await client.post(BASE, headers=_bearer(admin), json=_create_body([group.id]))
    assert created.status_code == 201, created.text
    row_id = created.json()["id"]
    changed = await client.put(
        f"{BASE}/{row_id}/token", headers=_bearer(admin), json={"token": TOKEN_B}
    )
    assert changed.status_code == 200, changed.text
    deleted = await client.delete(f"{BASE}/{row_id}", headers=_bearer(admin))
    assert deleted.status_code == 204, deleted.text

    factory = await _factory(client)
    async with factory() as session:
        rows = (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.target_table == "vcs_connections", AuditLog.target_id == row_id)
                .order_by(AuditLog.created_at)
            )
        ).scalars().all()
        leaked = (
            await session.execute(
                text(
                    "SELECT count(*) FROM audit_logs a "
                    "WHERE strpos(a::text, :first) > 0 OR strpos(a::text, :second) > 0"
                ),
                {"first": first, "second": second},
            )
        ).scalar_one()

    assert [r.action for r in rows] == ["create", "update", "delete"]
    assert leaked == 0
    for row, name in zip(rows, (first, second, second), strict=True):
        assert row.diff["token_username"] == {"sha256": hashlib.sha256(name.encode()).hexdigest()}
