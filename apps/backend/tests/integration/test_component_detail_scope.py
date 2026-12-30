"""
``GET /v1/components/{id}`` answers from the scans the caller can see.

A component version is one catalogue row shared by every group, so the newest
scan that holds it can belong to anybody. These tests put a newer scan of
another group next to the caller's own and assert which one the answer came
from, and that nothing of the other one is in it.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from core.security import create_access_token
from models import (
    Component,
    ComponentVersion,
    License,
    LicenseFinding,
    Organization,
    Project,
    Scan,
    ScanComponent,
    Team,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from services.api_key_service import issue_api_key
from services.scan_resolution import latest_succeeded_scan_id
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_for,
    unique_suffix,
)

pytestmark = pytest.mark.integration

_BASE = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@dataclass
class _Seen:
    """One scan that holds the component, with values only it has."""

    project_id: uuid.UUID
    project_name: str
    scan_id: uuid.UUID
    mark: str
    cve: str
    license_id: str


class _World:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.component_id = uuid.UUID(int=0)

    async def setup(self) -> _World:
        self.org = await make_organization(self.session)
        purl = f"pkg:npm/shared-{unique_suffix()}"
        component = Component(purl=purl, package_type="npm", name="shared")
        self.session.add(component)
        await self.session.flush()
        version = ComponentVersion(
            component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0"
        )
        self.session.add(version)
        await self.session.commit()
        self.component_id = version.id
        return self

    async def group(self, *, parent: Team | None = None, org: Organization | None = None) -> Team:
        return await make_team(self.session, organization=org or self.org, parent=parent)

    async def user(self, *groups: Team, role: str = "viewer", superuser: bool = False) -> User:
        user = await make_user(self.session, is_superuser=superuser)
        for group in groups:
            await make_membership(self.session, user=user, team=group, role=role)
        return user

    async def seen(
        self,
        group: Team,
        *,
        day: int,
        status: str = "succeeded",
        archived: bool = False,
        superseded: bool = False,
        project: Project | None = None,
    ) -> _Seen:
        """A scan of ``day`` that holds the component."""
        project = project or await make_project(self.session, team=group, archived=archived)
        at = _BASE + timedelta(days=day)
        scan: Scan = await make_scan(
            self.session,
            project=project,
            status=status,
            created_at=at,
            superseded_at=at if superseded else None,
        )
        mark = f"mark-{unique_suffix()}"
        cve = f"CVE-2099-{unique_suffix()}"
        vulnerability = Vulnerability(
            external_id=cve, source="NVD", severity="critical", summary=cve
        )
        lic = License(spdx_id=f"LicenseRef-{mark}", name=mark, category="allowed")
        self.session.add_all([vulnerability, lic])
        await self.session.flush()
        self.session.add_all(
            [
                ScanComponent(
                    scan_id=scan.id,
                    component_version_id=self.component_id,
                    raw_data={"mark": mark},
                    dependency_scope="required",
                ),
                VulnerabilityFinding(
                    scan_id=scan.id,
                    component_version_id=self.component_id,
                    vulnerability_id=vulnerability.id,
                ),
                LicenseFinding(
                    scan_id=scan.id,
                    component_version_id=self.component_id,
                    license_id=lic.id,
                    kind="declared",
                ),
            ]
        )
        await self.session.commit()
        return _Seen(project.id, project.name, scan.id, mark, cve, f"LicenseRef-{mark}")


@pytest.fixture
async def world(client: AsyncClient) -> AsyncIterator[_World]:
    from core.db import _ensure_state

    factory: async_sessionmaker[AsyncSession] = _ensure_state(
        client._transport.app  # type: ignore[attr-defined]
    )
    async with factory() as session:
        yield await _World(session).setup()


async def _get(
    client: AsyncClient, world: _World, user: User, **context: uuid.UUID
) -> Response:
    token = create_access_token(
        subject=str(user.id), role="super_admin" if user.is_superuser else None
    )
    return await client.get(
        f"/v1/components/{world.component_id}",
        params={name: str(value) for name, value in context.items()},
        headers={"Authorization": f"Bearer {token}"},
    )


def _denied(logs: list[Any]) -> list[tuple[str, str]]:
    return [
        (e["actor_id"], e["target_team_id"])
        for e in logs
        if e["event"] == "authz.cross_team_attempt"
    ]


def _assert_from(
    response: Response, seen: _Seen, *hidden: _Seen, current: bool = True
) -> None:
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["project_id"] == str(seen.project_id)
    assert body["project_name"] == seen.project_name
    assert body["scan_id"] == str(seen.scan_id)
    assert body["is_current_scan"] is current
    assert body["raw_data"] == {"mark": seen.mark}
    assert [v["cve_id"] for v in body["vulnerabilities"]] == [seen.cve]
    assert body["license"] == seen.license_id
    for other in hidden:
        for value in (str(other.scan_id), other.mark, other.cve):
            assert value not in response.text
        if other.project_id != seen.project_id:
            assert str(other.project_id) not in response.text


@pytest.mark.parametrize("role", ["viewer", "developer", "group_admin"])
@pytest.mark.parametrize("other_org", [False, True], ids=["same-org", "other-org"])
async def test_another_groups_newer_scan_does_not_hide_the_component(
    client: AsyncClient, world: _World, role: str, other_org: bool
) -> None:
    mine = await world.group()
    org = await make_organization(world.session) if other_org else None
    theirs = await world.group(org=org)
    user = await world.user(mine, role=role)
    own = await world.seen(mine, day=1)
    other = await world.seen(theirs, day=2)

    _assert_from(await _get(client, world, user), own, other)


async def test_the_newest_visible_scan_answers(client: AsyncClient, world: _World) -> None:
    first, second, theirs = [await world.group() for _ in range(3)]
    user = await world.user(first, second)
    older = await world.seen(first, day=1)
    newer = await world.seen(second, day=2)
    other = await world.seen(theirs, day=3)

    _assert_from(await _get(client, world, user), newer, older, other)


async def test_only_invisible_scans_answer_as_an_unknown_id_does(
    client: AsyncClient, world: _World
) -> None:
    mine, theirs = await world.group(), await world.group()
    user = await world.user(mine)
    loner = await world.user()
    await world.seen(mine, day=1, status="failed")
    await world.seen(theirs, day=2)

    for caller in (user, loner):
        with capture_logs() as logs:
            response = await _get(client, world, caller)
        assert _denied(logs) == [(str(caller.id), str(theirs.id))]
        known = world.component_id
        world.component_id = uuid.uuid4()
        with capture_logs() as logs:
            unknown = await _get(client, world, caller)
        assert _denied(logs) == []
        assert (response.status_code, unknown.status_code) == (404, 404)
        assert response.text.replace(str(known), "ID") == unknown.text.replace(
            str(world.component_id), "ID"
        )
        world.component_id = known


@pytest.mark.parametrize("cascade", [True, False], ids=["cascade", "flat"])
async def test_a_subgroups_scan_counts_only_with_the_cascade(
    client: AsyncClient, world: _World, monkeypatch: pytest.MonkeyPatch, cascade: bool
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true" if cascade else "false")
    parent = await world.group()
    child = await world.group(parent=parent)
    user = await world.user(parent)
    child_member = await world.user(child)
    above = await world.seen(parent, day=1)
    below = await world.seen(child, day=2)

    expected, hidden = (below, above) if cascade else (above, below)
    _assert_from(await _get(client, world, user), expected, hidden)
    # A member of the subgroup never reads the parent's.
    _assert_from(await _get(client, world, child_member), below, above)


async def test_a_super_admin_reads_the_newest_of_all(client: AsyncClient, world: _World) -> None:
    mine, theirs = await world.group(), await world.group()
    admin = await world.user(superuser=True)
    older = await world.seen(mine, day=1)
    newer = await world.seen(theirs, day=2)

    _assert_from(await _get(client, world, admin), newer, older)


async def test_a_demo_super_admin_reads_the_demo_groups_only(
    client: AsyncClient, world: _World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import demo_scope

    demo = await world.group()
    outside = await world.group(org=await make_organization(world.session))
    admin = await world.user(superuser=True)
    shown = await world.seen(demo, day=1)
    other = await world.seen(outside, day=2)
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    monkeypatch.setattr(demo_scope, "DEMO_ORG_SLUG", world.org.slug)

    _assert_from(await _get(client, world, admin), shown, other)


async def test_an_archived_projects_component_still_opens(
    client: AsyncClient, world: _World
) -> None:
    mine, theirs = await world.group(), await world.group()
    user = await world.user(mine)
    own = await world.seen(mine, day=1, archived=True)
    other = await world.seen(theirs, day=2)

    contexts: list[dict[str, uuid.UUID]] = [
        {},
        {"project_id": own.project_id},
        {"scan_id": own.scan_id},
        {"project_id": own.project_id, "scan_id": own.scan_id},
    ]
    for context in contexts:
        _assert_from(await _get(client, world, user, **context), own, other)


@pytest.mark.parametrize("name", ["project_id", "scan_id"])
async def test_an_id_that_is_not_one_is_a_422(
    client: AsyncClient, world: _World, name: str
) -> None:
    mine = await world.group()
    user = await world.user(mine)
    await world.seen(mine, day=1)
    token = create_access_token(subject=str(user.id), role=None)
    response = await client.get(
        f"/v1/components/{world.component_id}",
        params={name: "not-an-id"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    assert name in response.text


async def test_the_answer_names_its_scan(client: AsyncClient, world: _World) -> None:
    mine = await world.group()
    user = await world.user(mine)
    own = await world.seen(mine, day=1)

    body = (await _get(client, world, user)).json()
    assert datetime.fromisoformat(body["scan_created_at"]) == _BASE + timedelta(days=1)
    assert body["scan_release"] is None

    scan = await world.session.get(Scan, own.scan_id)
    assert scan is not None
    scan.scan_metadata = {"release": " v1.2.3 "}
    await world.session.commit()
    assert (await _get(client, world, user)).json()["scan_release"] == "v1.2.3"


async def test_a_component_only_an_older_snapshot_holds_still_opens(
    client: AsyncClient, world: _World
) -> None:
    mine, theirs = await world.group(), await world.group()
    user = await world.user(mine)
    project = await make_project(world.session, team=mine)
    own = await world.seen(mine, day=1, superseded=True, project=project)
    await make_scan(
        world.session, project=project, status="succeeded", created_at=_BASE + timedelta(days=3)
    )
    other = await world.seen(theirs, day=2)

    _assert_from(await _get(client, world, user), own, other, current=False)


async def test_the_route_takes_no_api_key(client: AsyncClient, world: _World) -> None:
    mine = await world.group()
    user = await world.user(mine, role="group_admin")
    own = await world.seen(mine, day=1)
    _row, plaintext = await issue_api_key(
        world.session,
        principal_for(user, team_ids=[mine.id], role="group_admin"),
        name="ci",
        scope="project",
        team_id=None,
        project_id=own.project_id,
    )
    response = await client.get(
        f"/v1/components/{world.component_id}",
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert response.status_code == 401
    # The key's owner opens it, so the 401 is about the key.
    _assert_from(await _get(client, world, user), own)


async def test_an_answer_is_not_logged_as_a_denied_read(
    client: AsyncClient, world: _World
) -> None:
    mine, theirs = await world.group(), await world.group()
    user = await world.user(mine)
    own = await world.seen(mine, day=1)
    await world.seen(theirs, day=2)

    contexts: list[dict[str, uuid.UUID]] = [
        {},
        {"project_id": own.project_id},
        {"scan_id": own.scan_id},
        {"project_id": own.project_id, "scan_id": own.scan_id},
    ]
    for context in contexts:
        with capture_logs() as logs:
            response = await _get(client, world, user, **context)
        _assert_from(response, own)
        assert _denied(logs) == []


async def test_the_project_named_answers_and_not_the_newest_one(
    client: AsyncClient, world: _World
) -> None:
    mine = await world.group()
    user = await world.user(mine)
    first = await world.seen(mine, day=1)
    second = await world.seen(mine, day=2)

    _assert_from(await _get(client, world, user), second, first)
    _assert_from(await _get(client, world, user, project_id=first.project_id), first, second)
    _assert_from(await _get(client, world, user, project_id=second.project_id), second, first)


async def test_a_pinned_scan_shows_its_own_values(client: AsyncClient, world: _World) -> None:
    mine = await world.group()
    user = await world.user(mine)
    project = await make_project(world.session, team=mine)
    old = await world.seen(mine, day=1, superseded=True, project=project)
    new = await world.seen(mine, day=2, project=project)

    in_project = {"project_id": project.id}
    _assert_from(await _get(client, world, user, **in_project), new, old)
    _assert_from(await _get(client, world, user, scan_id=new.scan_id), new, old)
    for context in ({**in_project, "scan_id": old.scan_id}, {"scan_id": old.scan_id}):
        _assert_from(await _get(client, world, user, **context), old, new, current=False)


async def test_the_main_line_answers_before_a_newer_scan_of_a_branch(
    client: AsyncClient, world: _World
) -> None:
    mine = await world.group()
    user = await world.user(mine)
    project = await make_project(world.session, team=mine)
    current = await world.seen(mine, day=1, project=project)
    later = await world.seen(mine, day=2, project=project)
    for seen, ref in ((current, "main"), (later, "feature")):
        scan = await world.session.get(Scan, seen.scan_id)
        assert scan is not None
        scan.ref = ref
    await world.session.commit()
    assert await latest_succeeded_scan_id(world.session, project.id) == current.scan_id

    _assert_from(await _get(client, world, user, project_id=project.id), current, later)
    _assert_from(await _get(client, world, user), later, current, current=False)


async def test_a_component_the_current_scan_dropped_opens_in_its_project(
    client: AsyncClient, world: _World
) -> None:
    mine = await world.group()
    user = await world.user(mine)
    project = await make_project(world.session, team=mine)
    old = await world.seen(mine, day=1, superseded=True, project=project)
    now = await make_scan(
        world.session, project=project, status="succeeded", created_at=_BASE + timedelta(days=3)
    )
    elsewhere = await world.seen(mine, day=2)

    response = await _get(client, world, user, project_id=project.id)
    _assert_from(response, old, elsewhere, current=False)
    pinned = await _get(client, world, user, project_id=project.id, scan_id=now.id)
    assert pinned.status_code == 404


async def test_every_miss_is_the_same_404(client: AsyncClient, world: _World) -> None:
    mine, theirs = await world.group(), await world.group()
    user = await world.user(mine)
    own = await world.seen(mine, day=1)
    sibling = await world.seen(mine, day=2)
    other = await world.seen(theirs, day=3)
    failed = await world.seen(mine, day=4, status="failed")
    running = await world.seen(mine, day=5, status="running")
    empty_project = await make_project(world.session, team=mine)
    empty = await make_scan(world.session, project=empty_project, status="succeeded")
    their_attempt = [(str(user.id), str(theirs.id))]

    misses: list[tuple[dict[str, uuid.UUID], list[tuple[str, str]]]] = [
        ({"project_id": uuid.uuid4()}, []),
        ({"scan_id": uuid.uuid4()}, []),
        ({"project_id": own.project_id, "scan_id": uuid.uuid4()}, []),
        ({"project_id": own.project_id, "scan_id": sibling.scan_id}, []),
        ({"project_id": empty_project.id}, []),
        ({"project_id": empty_project.id, "scan_id": empty.id}, []),
        ({"scan_id": empty.id}, []),
        ({"scan_id": failed.scan_id}, []),
        ({"scan_id": running.scan_id}, []),
        ({"project_id": running.project_id}, []),
        ({"project_id": other.project_id}, their_attempt),
        ({"scan_id": other.scan_id}, their_attempt),
        ({"project_id": own.project_id, "scan_id": other.scan_id}, their_attempt),
        ({"project_id": other.project_id, "scan_id": own.scan_id}, their_attempt),
    ]
    bodies = set()
    for context, attempts in misses:
        with capture_logs() as logs:
            response = await _get(client, world, user, **context)
        assert response.status_code == 404, context
        assert response.headers["content-type"] == "application/problem+json"
        assert _denied(logs) == attempts, context
        bodies.add(response.text)
    assert len(bodies) == 1
    known, world.component_id = world.component_id, uuid.uuid4()
    unknown = await _get(client, world, user)
    assert unknown.text.replace(str(world.component_id), str(known)) == bodies.pop()
    world.component_id = known


async def test_a_role_only_super_admin_gets_the_same_404(
    client: AsyncClient, world: _World
) -> None:
    from core.security import CurrentUser
    from services.project_detail_service import ComponentNotFound, get_component_detail

    theirs = await world.group()
    other = await world.seen(theirs, day=1)
    user = await world.user()
    actor = principal_for(user, team_ids=[], role="super_admin")
    assert isinstance(actor, CurrentUser) and not actor.is_superuser
    contexts: list[dict[str, uuid.UUID]] = [{}, {"project_id": other.project_id}]
    for context in contexts:
        with pytest.raises(ComponentNotFound):
            await get_component_detail(
                world.session, component_version_id=world.component_id, actor=actor, **context
            )
