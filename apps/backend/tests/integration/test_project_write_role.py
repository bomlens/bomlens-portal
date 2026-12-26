# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Writes to a project need ``developer`` in the project's own group.

The role is the nearest one on the project's group path, and it is checked
before any state: the state scenes below would otherwise answer 409.
"""

from __future__ import annotations

import io
import json
import uuid
import zipfile
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.security import create_access_token
from models import APIKey, Component, ComponentApproval, Project, Scan, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    unique_suffix,
)

pytestmark = pytest.mark.integration

_SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}).encode()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import services.sbom_ingest_service as ingest
    import services.scan_service as scans

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setattr(ingest, "enqueue_scan", lambda scan: str(uuid.uuid4()))
    monkeypatch.setattr(scans, "enqueue_scan", lambda scan: str(uuid.uuid4()))


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@dataclass
class _Scene:
    user: User
    team_id: uuid.UUID
    project_id: uuid.UUID
    scan_id: uuid.UUID
    component_id: uuid.UUID

    @property
    def headers(self) -> dict[str, str]:
        role = "super_admin" if self.user.is_superuser else None
        token = create_access_token(subject=str(self.user.id), role=role)
        return {"Authorization": f"Bearer {token}"}


async def _scene(
    factory: async_sessionmaker[Any],
    *,
    here: str | None,
    above: str | None = None,
    superuser: bool = False,
    archived: bool = False,
    scan_status: str = "succeeded",
) -> _Scene:
    """A project in a child group. The caller holds ``here`` on that group and
    ``above`` on its parent, and is a developer of an unrelated group."""
    async with factory() as session:
        org = await make_organization(session)
        parent = await make_team(session, organization=org)
        team = await make_team(session, organization=org, parent=parent)
        other = await make_team(session, organization=org)
        user = await make_user(session, is_superuser=superuser)
        if not superuser:
            await make_membership(session, user=user, team=other, role="developer")
        if here is not None:
            await make_membership(session, user=user, team=team, role=here)
        if above is not None:
            await make_membership(session, user=user, team=parent, role=above)
        project = await make_project(session, team=team, archived=archived)
        scan = await make_scan(session, project=project, status=scan_status)
        name = f"pkg-{unique_suffix()}"
        component = Component(purl=f"pkg:npm/{name}", package_type="npm", name=name)
        session.add(component)
        await session.commit()
        return _Scene(user, team.id, project.id, scan.id, component.id)


def _zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app.py", "x = 1\n")
    return buffer.getvalue()


async def _call(client: AsyncClient, action: str, scene: _Scene) -> Response:
    headers, pid, sid = scene.headers, scene.project_id, scene.scan_id
    new_project = {"team_id": str(scene.team_id), "name": "New", "slug": f"new-{unique_suffix()}"}
    if action == "archive":
        return await client.delete(f"/v1/projects/{pid}", headers=headers)
    if action == "create":
        return await client.post("/v1/projects", headers=headers, json=new_project)
    if action == "create_batch":
        return await client.post(
            "/v1/projects:batch", headers=headers, json={"projects": [new_project]}
        )
    if action == "scan":
        return await client.post(
            f"/v1/projects/{pid}/scans", headers=headers, json={"kind": "source"}
        )
    if action == "scan_batch":
        return await client.post(
            "/v1/scans:batch", headers=headers, json={"project_ids": [str(pid)]}
        )
    if action == "sbom_ingest":
        return await client.post(
            f"/v1/projects/{pid}/sbom-ingest",
            headers=headers,
            files={"sbom": ("bom.cdx.json", _SBOM, "application/vnd.cyclonedx+json")},
        )
    if action == "source_archive":
        return await client.post(
            f"/v1/projects/{pid}/source-archive",
            headers=headers,
            files={"upload": ("src.zip", _zip(), "application/zip")},
        )
    if action == "scan_cancel":
        return await client.post(f"/v1/scans/{sid}/cancel", headers=headers)
    if action == "scan_delete":
        return await client.delete(f"/v1/scans/{sid}", headers=headers)
    if action == "api_key":
        return await client.post(
            "/v1/api-keys",
            headers=headers,
            json={"name": "ci", "scope": "project", "project_id": str(pid)},
        )
    if action == "approval":
        return await client.post(
            "/v1/approvals",
            headers=headers,
            json={"component_id": str(scene.component_id), "project_id": str(pid)},
        )
    raise AssertionError(action)  # pragma: no cover - parametrization guard


#: Action -> what a developer of the project's group gets.
_ACTIONS = {
    "archive": 204,
    "create": 201,
    "create_batch": 201,
    "scan": 202,
    "scan_batch": 201,
    "sbom_ingest": 202,
    "source_archive": 201,
    "scan_cancel": 200,
    "scan_delete": 204,
    "api_key": 201,
    "approval": 201,
}
#: A batch answers 201 or 207 and puts each outcome in its row.
_BATCHES = {"create_batch", "scan_batch"}


async def _footprint(factory: async_sessionmaker[Any], scene: _Scene) -> tuple[Any, ...]:
    """Everything the actions write, for "a refusal changed nothing"."""
    async with factory() as session:
        return (
            await session.scalar(select(Project.archived_at).where(Project.id == scene.project_id)),
            await session.scalar(
                select(func.count()).select_from(Project).where(Project.team_id == scene.team_id)
            ),
            (
                await session.execute(
                    select(Scan.id, Scan.status)
                    .where(Scan.project_id == scene.project_id)
                    .order_by(Scan.id)
                )
            ).all(),
            await session.scalar(
                select(func.count())
                .select_from(APIKey)
                .where(APIKey.project_id == scene.project_id)
            ),
            await session.scalar(
                select(func.count())
                .select_from(ComponentApproval)
                .where(ComponentApproval.project_id == scene.project_id)
            ),
        )


def _assert_forbidden(action: str, response: Response) -> None:
    if action in _BATCHES:
        assert response.status_code == 207, response.text
        assert [row["status"] for row in response.json()["rows"]] == ["forbidden"]
        return
    assert response.status_code == 403, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "developer" in response.json()["detail"] or action == "api_key"


def _assert_allowed(action: str, response: Response) -> None:
    assert response.status_code == _ACTIONS[action], response.text
    if action in _BATCHES:
        assert [row["status"] for row in response.json()["rows"]] == ["created"]


def _status_for(action: str) -> str:
    return "running" if action == "scan_cancel" else "succeeded"


@pytest.mark.parametrize("action", sorted(_ACTIONS))
async def test_a_viewer_of_the_projects_group_is_refused(
    client: AsyncClient, db_factory: async_sessionmaker[Any], action: str
) -> None:
    scene = await _scene(db_factory, here="viewer", scan_status=_status_for(action))
    before = await _footprint(db_factory, scene)
    _assert_forbidden(action, await _call(client, action, scene))
    assert await _footprint(db_factory, scene) == before


@pytest.mark.parametrize("role", ["developer", "group_admin"])
@pytest.mark.parametrize("action", sorted(_ACTIONS))
async def test_developer_and_above_are_let_through(
    client: AsyncClient, db_factory: async_sessionmaker[Any], action: str, role: str
) -> None:
    scene = await _scene(db_factory, here=role, scan_status=_status_for(action))
    _assert_allowed(action, await _call(client, action, scene))


@pytest.mark.parametrize("action", sorted(_ACTIONS))
async def test_a_super_admin_needs_no_membership(
    client: AsyncClient, db_factory: async_sessionmaker[Any], action: str
) -> None:
    scene = await _scene(db_factory, here=None, superuser=True, scan_status=_status_for(action))
    _assert_allowed(action, await _call(client, action, scene))


@pytest.mark.parametrize(
    ("action", "archived", "scan_status"),
    [
        ("scan", True, "succeeded"),
        ("scan", False, "queued"),
        ("scan_batch", True, "succeeded"),
        ("sbom_ingest", True, "succeeded"),
        ("sbom_ingest", False, "queued"),
        ("scan_cancel", False, "succeeded"),
        ("scan_delete", False, "running"),
        ("archive", True, "succeeded"),
    ],
)
async def test_the_role_is_answered_before_the_state(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    action: str,
    archived: bool,
    scan_status: str,
) -> None:
    scene = await _scene(db_factory, here="viewer", archived=archived, scan_status=scan_status)
    _assert_forbidden(action, await _call(client, action, scene))


@pytest.mark.parametrize(
    ("cascade", "above", "here", "allowed"),
    [
        ("true", "developer", None, True),
        ("true", "viewer", None, False),
        # The nearest membership decides, in both directions.
        ("true", "group_admin", "viewer", False),
        ("true", "viewer", "developer", True),
        # Off, only the project's own group counts.
        ("false", "developer", None, False),
        ("false", "group_admin", "viewer", False),
        ("false", "viewer", "developer", True),
    ],
)
@pytest.mark.parametrize("action", sorted(_ACTIONS))
async def test_the_nearest_role_on_the_group_path_decides(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    cascade: str,
    above: str,
    here: str | None,
    allowed: bool,
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", cascade)
    scene = await _scene(db_factory, here=here, above=above, scan_status=_status_for(action))
    response = await _call(client, action, scene)
    if allowed:
        _assert_allowed(action, response)
    elif cascade == "false" and here is None and action not in _BATCHES:
        # No reach at all: each surface keeps its own answer for an outsider.
        assert response.status_code in (403, 404), response.text
    else:
        _assert_forbidden(action, response)


@pytest.mark.parametrize("role", ["viewer", "developer"])
async def test_a_service_account_is_held_to_its_role_in_the_group(
    client: AsyncClient, db_factory: async_sessionmaker[Any], role: str
) -> None:
    """The key's principal is the account; an org key carries every membership
    it has, and only the one on the project's group path counts."""
    from core.security import CurrentUser
    from services.api_key_service import issue_api_key

    scene = await _scene(db_factory, here=role)
    async with db_factory() as session:
        account = await session.get(User, scene.user.id)
        assert account is not None
        account.is_service_account = True
        await session.commit()
        # Issued under a super-admin principal carrying the account's id: the
        # key resolves to the account's own memberships.
        _row, key = await issue_api_key(
            session,
            CurrentUser(id=account.id, email=account.email, role="super_admin", is_superuser=True),
            name="ci",
            scope="org",
            team_id=None,
            project_id=None,
            permission_breadth="read_write",
        )
    response = await client.post(
        f"/v1/projects/{scene.project_id}/scans",
        headers={"Authorization": f"Bearer {key}"},
        json={"kind": "source"},
    )
    if role == "viewer":
        _assert_forbidden("scan", response)
    else:
        _assert_allowed("scan", response)
    # Archiving takes no API key at all.
    archived = await client.delete(
        f"/v1/projects/{scene.project_id}", headers={"Authorization": f"Bearer {key}"}
    )
    assert archived.status_code == 401, archived.text
