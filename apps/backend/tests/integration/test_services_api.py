"""
Services over HTTP (stage 3, unit 3-05), on a real database.

What is asserted is the boundary, per the 3-04 security review hand-over:

- ``SERVICES_ENABLED`` off: every route answers what an unknown path answers.
- Reads: a service is visible through its owner group; its linked projects
  are filtered at read time by the caller's access, the owner group's tree
  and archiving, in the detail and in every count.
- Links: the project's existence is answered first (404), then the grade
  (403), then the state (409); a trigger refusal is the same 404 and carries
  no constraint name.
- ``organization_id`` comes from the owner group; a move needs Team Admin of
  both groups, and a hidden target group is 404.
- Exposure and environment need Team Admin; a lowering change is flagged in
  the audit diff and in the history.
- Writes are ORM writes bound to the owner group's audit scope.
- Lifecycle: create, link, reparent the project's group out of the tree, the
  read drops the link, relinking and unlinking are refused, moving back brings
  it back; an owner move removes such stale links first.
- Writes lock the service row (and a linked project's row) and check again
  against the locked row, so a concurrent move or archive is not raced.
- History rows of an earlier owner group are shown only to callers who reach
  that group; the actor only to Team Admin of the owner group.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

from core.security import CurrentUser, create_access_token
from models import AuditLog, Project, User
from models.service import Service, ServiceProject
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

PROBLEM_JSON = "application/problem+json"
# Spelled out: the wire value is the contract.
ARCHIVED_TYPE = "https://docs.trustedoss.io/errors/service-project-archived"
LINKED_TYPE = "https://docs.trustedoss.io/errors/service-project-already-linked"
NAME_TYPE = "https://docs.trustedoss.io/errors/service-name-taken"
MOVE_TYPE = "https://docs.trustedoss.io/errors/service-owner-move-leaves-link"

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def _factory(client: AsyncClient):
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


def _auth(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


class World:
    """One organization: parent group P with child C, sibling S, and people.

    - admin: group_admin of P (reaches C through the cascade)
    - developer, viewer: of P
    - outsider: group_admin of S only
    - stranger: group_admin in another organization
    Projects: p_own in P, p_child in C, p_sibling in S, p_other in the other
    organization's group.
    """

    org: Any
    p: Any
    c: Any
    s: Any
    other_org: Any
    other_group: Any
    users: dict[str, User]
    projects: dict[str, Project]


async def _world(client: AsyncClient) -> World:
    w = World()
    factory = await _factory(client)
    async with factory() as session:
        # Direct writes are the subject; under the default a lowering opens a
        # request (test_service_attribute_requests.py).
        w.org = await make_organization(session, policy_change_approval="off")
        w.p = await make_team(session, organization=w.org)
        w.c = await make_team(session, organization=w.org, parent=w.p)
        w.s = await make_team(session, organization=w.org)
        w.other_org = await make_organization(session, policy_change_approval="off")
        w.other_group = await make_team(session, organization=w.other_org)
        w.users = {}
        for name, group, role in (
            ("admin", w.p, "group_admin"),
            ("developer", w.p, "developer"),
            ("viewer", w.p, "viewer"),
            ("outsider", w.s, "group_admin"),
            ("stranger", w.other_group, "group_admin"),
        ):
            user = await make_user(session)
            await make_membership(session, user=user, team=group, role=role)
            w.users[name] = user
        w.users["super"] = await make_user(session, is_superuser=True)
        w.projects = {
            "own": await make_project(session, team=w.p),
            "child": await make_project(session, team=w.c),
            "sibling": await make_project(session, team=w.s),
            "other": await make_project(session, team=w.other_group),
        }
    return w


async def _create(client: AsyncClient, w: World, **body: Any) -> dict[str, Any]:
    payload = {"owner_group_id": str(w.p.id), "name": f"svc-{uuid.uuid4().hex[:8]}", **body}
    response = await client.post("/v1/services", json=payload, headers=_auth(w.users["admin"]))
    assert response.status_code == 201, response.text
    created: dict[str, Any] = response.json()
    return created


async def _link(client: AsyncClient, w: World, service_id: str, project: str, who: str = "admin"):
    return await client.post(
        f"/v1/services/{service_id}/projects",
        json={"project_id": str(w.projects[project].id)},
        headers=_auth(w.users[who]),
    )


async def _detail(client: AsyncClient, w: World, service_id: str, who: str = "admin"):
    return await client.get(f"/v1/services/{service_id}", headers=_auth(w.users[who]))


def _linked_ids(detail: dict[str, Any]) -> set[str]:
    return {p["id"] for p in detail["projects"]}


async def _audit_rows(client: AsyncClient, table: str, target_id: str) -> list[AuditLog]:
    factory = await _factory(client)
    async with factory() as session:
        rows = await session.execute(
            sa.select(AuditLog)
            .where(AuditLog.target_table == table, AuditLog.target_id == target_id)
            .order_by(AuditLog.created_at, AuditLog.id)
        )
        return list(rows.scalars())


# ---------------------------------------------------------------------------
# The flag
# ---------------------------------------------------------------------------

_ROUTES = [
    ("GET", "/v1/services", None),
    ("POST", "/v1/services", {"owner_group_id": str(uuid.uuid4()), "name": "x"}),
    ("GET", f"/v1/services/{uuid.uuid4()}", None),
    ("PATCH", f"/v1/services/{uuid.uuid4()}", {"name": "x"}),
    ("GET", f"/v1/services/{uuid.uuid4()}/history", None),
    ("POST", f"/v1/services/{uuid.uuid4()}/projects", {"project_id": str(uuid.uuid4())}),
    ("DELETE", f"/v1/services/{uuid.uuid4()}/projects/{uuid.uuid4()}", None),
    # A method no route takes: would be 405 naming the path.
    ("PUT", f"/v1/services/{uuid.uuid4()}", {"name": "x"}),
    ("DELETE", f"/v1/services/{uuid.uuid4()}", None),
    # A trailing slash: with the routes matching, the router would answer 307
    # to the path without it and so give the surface away.
    ("GET", "/v1/services/", None),
    ("POST", "/v1/services/", {"owner_group_id": str(uuid.uuid4()), "name": "x"}),
    ("GET", f"/v1/services/{uuid.uuid4()}/", None),
    ("PATCH", f"/v1/services/{uuid.uuid4()}/", {"name": "x"}),
    ("GET", f"/v1/services/{uuid.uuid4()}/history/", None),
    ("POST", f"/v1/services/{uuid.uuid4()}/projects/", {"project_id": str(uuid.uuid4())}),
    ("DELETE", f"/v1/services/{uuid.uuid4()}/projects/{uuid.uuid4()}/", None),
]


def _unknown(path: str) -> str:
    return path.replace("/v1/services", "/v1/no-such-surface", 1)


@pytest.mark.parametrize(("method", "path", "body"), _ROUTES)
@pytest.mark.parametrize("authenticated", [False, True])
async def test_off_every_route_answers_like_an_unknown_path(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    path: str,
    body: dict[str, Any] | None,
    authenticated: bool,
) -> None:
    monkeypatch.delenv("SERVICES_ENABLED", raising=False)
    headers: dict[str, str] = {}
    if authenticated:
        w = await _world(client)
        headers = _auth(w.users["admin"])
    answer = await client.request(method, path, json=body, headers=headers, follow_redirects=False)
    unknown = await client.request(
        method, _unknown(path), json=body, headers=headers, follow_redirects=False
    )
    assert unknown.status_code == 404
    assert answer.status_code == 404
    assert answer.headers["content-type"] == unknown.headers["content-type"] == PROBLEM_JSON
    got, expected = answer.json(), unknown.json()
    assert got.pop("instance") == path
    expected.pop("instance")
    assert got == expected


async def test_off_even_a_body_that_does_not_parse_is_404(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    answer = await client.post(
        "/v1/services", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert answer.status_code == 404
    assert answer.json()["title"] == "Not Found"


async def test_on_the_routes_exist(client: AsyncClient, enabled: None) -> None:
    assert (await client.get("/v1/services")).status_code == 401
    assert (await client.delete(f"/v1/services/{uuid.uuid4()}")).status_code == 405


def test_the_schema_follows_the_flag_each_time_it_is_built(
    app, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The schema is cached; the cache is keyed on the flag, so turning it on
    or off is seen by the next build and not frozen at the first one."""

    def services_paths() -> list[str]:
        return [p for p in app.openapi()["paths"] if p.startswith("/v1/services")]

    monkeypatch.delenv("SERVICES_ENABLED", raising=False)
    assert services_paths() == []
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    assert sorted(services_paths()) == [
        "/v1/services",
        "/v1/services/{service_id}",
        "/v1/services/{service_id}/history",
        "/v1/services/{service_id}/projects",
        "/v1/services/{service_id}/projects/{project_id}",
    ]
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    assert services_paths() == []


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


async def test_create_takes_the_organization_from_the_owner_group(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w, exposure="internet")
    assert created["organization_id"] == str(w.org.id)
    assert created["owner_group_name"] == w.p.name
    assert created["environment"] == "unknown"
    # The client cannot name one.
    refused = await client.post(
        "/v1/services",
        json={"owner_group_id": str(w.p.id), "name": "n", "organization_id": str(w.other_org.id)},
        headers=_auth(w.users["admin"]),
    )
    assert refused.status_code == 422


@pytest.mark.parametrize(
    ("who", "status"),
    [("stranger", 404), ("outsider", 404), ("viewer", 403), ("developer", 403), ("admin", 201)],
)
async def test_create_order_and_grade(
    client: AsyncClient, enabled: None, who: str, status: int
) -> None:
    w = await _world(client)
    response = await client.post(
        "/v1/services",
        json={"owner_group_id": str(w.p.id), "name": "payments"},
        headers=_auth(w.users[who]),
    )
    assert response.status_code == status, response.text
    if status == 404:
        assert response.json()["title"] == "Group Not Found"


async def test_create_a_taken_name_is_409(client: AsyncClient, enabled: None) -> None:
    w = await _world(client)
    first = await _create(client, w)
    again = await client.post(
        "/v1/services",
        json={"owner_group_id": str(w.p.id), "name": first["name"]},
        headers=_auth(w.users["admin"]),
    )
    assert again.status_code == 409
    assert again.json()["type"] == NAME_TYPE


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


async def test_a_service_is_visible_through_its_owner_group(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    for who in ("admin", "developer", "viewer", "super"):
        assert (await _detail(client, w, created["id"], who)).status_code == 200
        # Filtered to the group: a super admin's unfiltered list spans every
        # service in the database and pages past this one.
        listed = await client.get(
            "/v1/services", params={"owner_group_id": str(w.p.id)}, headers=_auth(w.users[who])
        )
        assert created["id"] in {s["id"] for s in listed.json()["items"]}
    for who in ("outsider", "stranger"):
        answer = await _detail(client, w, created["id"], who)
        assert answer.status_code == 404
        assert answer.json()["title"] == "Service Not Found"
        listed = await client.get(
            "/v1/services", params={"owner_group_id": str(w.p.id)}, headers=_auth(w.users[who])
        )
        assert listed.json()["items"] == []
        history = await client.get(
            f"/v1/services/{created['id']}/history", headers=_auth(w.users[who])
        )
        assert history.status_code == 404


async def test_archived_projects_are_left_out_of_detail_and_counts(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    for name in ("own", "child"):
        assert (await _link(client, w, created["id"], name)).status_code == 201
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            sa.update(Project)
            .where(Project.id == w.projects["child"].id)
            .values(archived_at=sa.func.now())
        )
        await session.commit()
    detail = (await _detail(client, w, created["id"])).json()
    assert _linked_ids(detail) == {str(w.projects["own"].id)}
    assert detail["linked_project_count"] == 1
    listed = await client.get(
        "/v1/services", params={"owner_group_id": str(w.p.id)}, headers=_auth(w.users["admin"])
    )
    [item] = listed.json()["items"]
    assert item["linked_project_count"] == 1


async def test_the_cascade_off_drops_links_below_the_owner_group(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    for name in ("own", "child"):
        assert (await _link(client, w, created["id"], name)).status_code == 201
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    # The super admin reads every project, so only the tree condition decides.
    for who in ("admin", "super"):
        detail = (await _detail(client, w, created["id"], who)).json()
        assert _linked_ids(detail) == {str(w.projects["own"].id)}, who
        assert detail["linked_project_count"] == 1, who
    # And a new link below the owner group is refused like a hidden project,
    # also for a super admin who can read it and whom the trigger (which
    # follows the stored path, not the setting) would let through.
    other = await _create(client, w)
    for who in ("admin", "super"):
        refused = await _link(client, w, other["id"], "child", who)
        assert refused.status_code == 404, who
        assert refused.json()["title"] == "Project Not Found"


@pytest.mark.parametrize("scope", ["project", "team", "org"])
async def test_an_api_key_gets_401(client: AsyncClient, enabled: None, scope: str) -> None:
    from tests._security_check_upload import issue_key

    w = await _world(client)
    created = await _create(client, w)
    factory = await _factory(client)
    _key_id, token = await issue_key(
        factory,
        issuer=w.users["admin"],
        scope=scope,
        team_id=w.p.id,
        project_id=w.projects["own"].id,
    )
    headers = {"Authorization": f"Bearer {token}"}
    for method, path, body in (
        ("GET", "/v1/services", None),
        ("GET", f"/v1/services/{created['id']}", None),
        ("PATCH", f"/v1/services/{created['id']}", {"name": "renamed"}),
    ):
        answer = await client.request(method, path, json=body, headers=headers)
        assert answer.status_code == 401, (method, path, answer.text)


async def test_the_read_filter_keeps_the_callers_own_project_access(
    client: AsyncClient, enabled: None
) -> None:
    """The caller-access condition on its own, below the tree condition.

    Through HTTP it is shadowed: reaching the service means reaching the
    owner group and so its tree. A principal that reaches only one child of
    the owner group shows the condition alone.
    """
    from services.service_catalog import linked_project_scope

    w = await _world(client)
    factory = await _factory(client)
    async with factory() as session:
        sibling_child = await make_team(session, organization=w.org, parent=w.p)
        hidden = await make_project(session, team=sibling_child)
        actor = CurrentUser(
            id=uuid.uuid4(),
            email="x@example.com",
            role="viewer",
            team_ids=[w.c.id],
            team_roles={w.c.id: "viewer"},
        )
        rows = await session.execute(
            sa.select(Project.id).where(
                Project.id.in_([w.projects["child"].id, hidden.id]),
                linked_project_scope(actor, owner_group_id=w.p.id, organization_id=w.org.id),
            )
        )
        assert set(rows.scalars()) == {w.projects["child"].id}


async def test_a_project_moved_into_another_organization_is_dropped(
    client: AsyncClient, enabled: None
) -> None:
    """The database lets a group's parent sit in another organization, so a
    group of another organization can carry the owner group in its path. A
    linked project moved there passes the tree condition; the organization
    condition drops it, even for a super admin who can read it."""
    w = await _world(client)
    created = await _create(client, w)
    assert (await _link(client, w, created["id"], "own")).status_code == 201
    factory = await _factory(client)
    async with factory() as session:
        foreign = await make_team(session, organization=w.other_org, parent=w.p)
        assert w.p.id in list(foreign.path)
        await session.execute(
            sa.update(Project).where(Project.id == w.projects["own"].id).values(group_id=foreign.id)
        )
        await session.commit()
    detail = (await _detail(client, w, created["id"], "super")).json()
    assert _linked_ids(detail) == set()
    assert detail["linked_project_count"] == 0


# ---------------------------------------------------------------------------
# Lifecycle: a reparent leaves a stale link that reads drop
# ---------------------------------------------------------------------------


async def test_lifecycle_reparent_drops_the_link_and_relink_is_refused(
    client: AsyncClient, enabled: None
) -> None:
    from services.group_service import reparent

    w = await _world(client)
    created = await _create(client, w)
    assert (await _link(client, w, created["id"], "child")).status_code == 201
    detail = (await _detail(client, w, created["id"])).json()
    assert _linked_ids(detail) == {str(w.projects["child"].id)}

    factory = await _factory(client)
    root = CurrentUser(
        id=w.users["super"].id, email="s@example.com", role="super_admin", is_superuser=True
    )
    async with factory() as session:
        await reparent(session, actor=root, group_id=w.c.id, new_parent_id=w.s.id)

    # The link row is still there; no read shows it.
    async with factory() as session:
        still = await session.execute(
            sa.select(ServiceProject.id).where(
                ServiceProject.service_id == uuid.UUID(created["id"])
            )
        )
        assert still.first() is not None
    # Not for the admin, who cannot read the project where it is now, and not
    # for a super admin, who can: only the tree condition drops it for them.
    for who in ("admin", "super"):
        detail = (await _detail(client, w, created["id"], who)).json()
        assert _linked_ids(detail) == set(), who
        assert detail["linked_project_count"] == 0, who
        listed = await client.get(
            "/v1/services", params={"owner_group_id": str(w.p.id)}, headers=_auth(w.users[who])
        )
        assert [s["linked_project_count"] for s in listed.json()["items"]] == [0], who

    # A super admin sees the project and still cannot relink it.
    relink = await client.post(
        f"/v1/services/{created['id']}/projects",
        json={"project_id": str(w.projects["child"].id)},
        headers=_auth(w.users["super"]),
    )
    assert relink.status_code == 404
    assert relink.json()["title"] == "Project Not Found"

    # Someone who cannot read the project where it is now cannot remove it:
    # the answer is the same 404 as for a link that is not there.
    hidden = await client.delete(
        f"/v1/services/{created['id']}/projects/{w.projects['child'].id}",
        headers=_auth(w.users["admin"]),
    )
    assert hidden.status_code == 404
    assert hidden.json()["title"] == "Project Not Found"

    # A stale link is not there for unlink either, not even for a super admin
    # who can read the project: the same 404 as a link that never existed.
    stale = await client.delete(
        f"/v1/services/{created['id']}/projects/{w.projects['child'].id}",
        headers=_auth(w.users["super"]),
    )
    assert stale.status_code == 404
    assert stale.json()["title"] == "Project Not Found"

    # Moved back, the link reads again; it was never removed.
    async with factory() as session:
        await reparent(session, actor=root, group_id=w.c.id, new_parent_id=w.p.id)
    detail = (await _detail(client, w, created["id"])).json()
    assert _linked_ids(detail) == {str(w.projects["child"].id)}
    assert (await _link(client, w, created["id"], "child")).status_code == 409


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------


async def test_a_trigger_refusal_is_the_hidden_project_answer(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the request's own tree check out of the way, the 0119 trigger
    refuses; the answer is the plain 404 and names no constraint."""
    from services import service_catalog
    from services.group_service import subtree_scope_filter as real

    w = await _world(client)
    created = await _create(client, w)

    def everywhere(ids):  # noqa: ANN001, ANN202
        return sa.true() if list(ids) == [w.p.id] else real(ids)

    monkeypatch.setattr(service_catalog, "subtree_scope_filter", everywhere)
    answer = await client.post(
        f"/v1/services/{created['id']}/projects",
        json={"project_id": str(w.projects["sibling"].id)},
        headers=_auth(w.users["super"]),
    )
    assert answer.status_code == 404
    body = answer.json()
    assert body["title"] == "Project Not Found"
    text = answer.text
    assert "trg_" not in text and "violat" not in text and "service_projects" not in text


async def test_link_writes_an_audit_row_in_the_owner_group(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    linked = await _link(client, w, created["id"], "child")
    assert linked.status_code == 201
    factory = await _factory(client)
    async with factory() as session:
        link_id = (
            await session.execute(
                sa.select(ServiceProject.id).where(
                    ServiceProject.service_id == uuid.UUID(created["id"])
                )
            )
        ).scalar_one()
    [row] = await _audit_rows(client, "service_projects", str(link_id))
    assert row.action == "create"
    assert row.group_id == w.p.id
    assert row.actor_user_id == w.users["admin"].id

    removed = await client.delete(
        f"/v1/services/{created['id']}/projects/{w.projects['child'].id}",
        headers=_auth(w.users["admin"]),
    )
    assert removed.status_code == 204
    rows = await _audit_rows(client, "service_projects", str(link_id))
    assert [r.action for r in rows] == ["create", "delete"]
    assert rows[1].group_id == w.p.id
    [created_row] = await _audit_rows(client, "services", created["id"])
    assert created_row.group_id == w.p.id


@pytest.mark.parametrize(
    ("who", "status"), [("outsider", 404), ("viewer", 403), ("developer", 403), ("admin", 204)]
)
async def test_unlink_order_and_grade(
    client: AsyncClient, enabled: None, who: str, status: int
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    assert (await _link(client, w, created["id"], "own")).status_code == 201
    answer = await client.delete(
        f"/v1/services/{created['id']}/projects/{w.projects['own'].id}",
        headers=_auth(w.users[who]),
    )
    assert answer.status_code == status
    # A link that is not there is 404 for the admin too.
    missing = await client.delete(
        f"/v1/services/{created['id']}/projects/{w.projects['child'].id}",
        headers=_auth(w.users["admin"]),
    )
    assert missing.status_code == 404


# ---------------------------------------------------------------------------
# Update: owner move, exposure and environment
# ---------------------------------------------------------------------------


async def test_owner_move_needs_admin_of_both_groups(client: AsyncClient, enabled: None) -> None:
    w = await _world(client)
    created = await _create(client, w)
    factory = await _factory(client)
    async with factory() as session:
        # Admin of P and only a developer of S.
        await make_membership(session, user=w.users["admin"], team=w.s, role="developer")
        both = await make_user(session)
        await make_membership(session, user=both, team=w.p, role="group_admin")
        await make_membership(session, user=both, team=w.s, role="group_admin")
    # The target group's admin who is not the old group's.
    refused_new_only = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.s.id)},
        headers=_auth(w.users["outsider"]),
    )
    assert refused_new_only.status_code == 404  # cannot see the service at all
    refused_old_only = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.s.id)},
        headers=_auth(w.users["admin"]),
    )
    assert refused_old_only.status_code == 403
    # Admin of the new group, only a developer of the old one.
    async with factory() as session:
        dev_old = await make_user(session)
        await make_membership(session, user=dev_old, team=w.p, role="developer")
        await make_membership(session, user=dev_old, team=w.s, role="group_admin")
    refused_new_admin_only = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.s.id)},
        headers=_auth(dev_old),
    )
    assert refused_new_admin_only.status_code == 403
    hidden_target = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.other_group.id)},
        headers=_auth(both),
    )
    assert hidden_target.status_code == 404
    assert hidden_target.json()["title"] == "Group Not Found"
    moved = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.s.id)},
        headers=_auth(both),
    )
    assert moved.status_code == 200, moved.text
    assert moved.json()["owner_group_id"] == str(w.s.id)
    rows = await _audit_rows(client, "services", created["id"])
    updates = [r for r in rows if r.action != "service.moved_in"]
    assert updates[-1].diff is not None
    assert updates[-1].diff["owner_group_id"] == str(w.s.id)
    assert updates[-1].group_id == w.p.id  # bound to the group it left
    # And one bound to the group it arrived in, so that group's history has it.
    arrivals = [r for r in rows if r.action == "service.moved_in"]
    assert len(arrivals) == 1
    assert arrivals[0].group_id == w.s.id
    assert arrivals[0].actor_user_id == both.id
    assert arrivals[0].diff == {
        "owner_group_id": str(w.s.id),
        "organization_id": str(w.org.id),
        "previous_owner_group_id": str(w.p.id),
        "previous_organization_id": str(w.org.id),
    }


async def test_owner_move_to_another_organization_takes_that_organization(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    moved = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.other_group.id)},
        headers=_auth(w.users["super"]),
    )
    assert moved.status_code == 200, moved.text
    assert moved.json()["organization_id"] == str(w.other_org.id)


async def test_owner_move_that_leaves_a_link_outside_is_409(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    assert (await _link(client, w, created["id"], "own")).status_code == 201
    answer = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.c.id)},
        headers=_auth(w.users["super"]),
    )
    assert answer.status_code == 409
    assert answer.json()["type"] == MOVE_TYPE
    assert "trg_" not in answer.text and "violat" not in answer.text


@pytest.mark.parametrize("field", ["exposure", "environment"])
@pytest.mark.parametrize(("who", "status"), [("viewer", 403), ("developer", 403), ("admin", 200)])
async def test_exposure_and_environment_need_team_admin(
    client: AsyncClient, enabled: None, field: str, who: str, status: int
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    value = {"exposure": "internal", "environment": "non_production"}[field]
    answer = await client.patch(
        f"/v1/services/{created['id']}", json={field: value}, headers=_auth(w.users[who])
    )
    assert answer.status_code == status, answer.text
    factory = await _factory(client)
    async with factory() as session:
        stored = await session.get(Service, uuid.UUID(created["id"]))
        assert stored is not None
        assert getattr(stored, field) == (value if status == 200 else "unknown")


@pytest.mark.parametrize(
    ("field", "start", "end", "lowered"),
    [
        ("exposure", "internet", "internal", True),
        ("exposure", "unknown", "internal", True),
        ("exposure", "internet", "unknown", False),
        ("exposure", "internal", "internet", False),
        ("environment", "production", "non_production", True),
        ("environment", "production", "unknown", False),
        ("environment", "non_production", "production", False),
    ],
)
async def test_a_lowering_change_is_flagged_in_the_audit_diff_and_history(
    client: AsyncClient, enabled: None, field: str, start: str, end: str, lowered: bool
) -> None:
    w = await _world(client)
    created = await _create(client, w, **{field: start})
    answer = await client.patch(
        f"/v1/services/{created['id']}", json={field: end}, headers=_auth(w.users["admin"])
    )
    assert answer.status_code == 200, answer.text
    rows = await _audit_rows(client, "services", created["id"])
    update = rows[-1]
    assert update.action == "update"
    diff = update.diff
    assert diff is not None
    assert diff[field] == end
    assert diff[f"previous_{field}"] == start
    assert diff[f"{field}_lowered"] is lowered
    assert diff["lowered"] is lowered

    history = await client.get(
        f"/v1/services/{created['id']}/history", headers=_auth(w.users["viewer"])
    )
    assert history.status_code == 200
    entries = history.json()["items"]
    assert [e["action"] for e in entries] == ["update", "create"]
    assert entries[0][field] == end
    assert entries[0][f"previous_{field}"] == start
    assert entries[0]["lowered"] is lowered
    assert entries[1][field] == start
    assert entries[1]["lowered"] is False


async def test_history_leaves_out_changes_of_other_fields(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    for body in ({"name": "renamed"}, {"data_classification": "restricted"}):
        answer = await client.patch(
            f"/v1/services/{created['id']}", json=body, headers=_auth(w.users["admin"])
        )
        assert answer.status_code == 200
    history = await client.get(
        f"/v1/services/{created['id']}/history", headers=_auth(w.users["admin"])
    )
    assert [e["action"] for e in history.json()["items"]] == ["create"]
    assert history.json()["total"] == 1


async def test_owner_team_can_be_set_and_cleared(client: AsyncClient, enabled: None) -> None:
    w = await _world(client)
    created = await _create(client, w, owner_team="Platform")
    assert created["owner_team"] == "Platform"
    cleared = await client.patch(
        f"/v1/services/{created['id']}", json={"owner_team": None}, headers=_auth(w.users["admin"])
    )
    assert cleared.json()["owner_team"] is None
    untouched = await client.patch(
        f"/v1/services/{created['id']}", json={"name": "n2"}, headers=_auth(w.users["admin"])
    )
    assert untouched.json()["owner_team"] is None


# ---------------------------------------------------------------------------
# Races: a write checks again against the locked row
# ---------------------------------------------------------------------------


async def _blocked(task: asyncio.Task[Any]) -> bool:
    """True if *task* is still waiting after a pause long enough for any
    request that does not wait on a lock to have answered."""
    await asyncio.sleep(0.5)
    return not task.done()


@pytest.mark.parametrize("write", ["update", "owner_move", "link", "unlink"])
async def test_a_write_waits_for_a_concurrent_move_and_then_refuses(
    client: AsyncClient, enabled: None, write: str
) -> None:
    """The admin of P only has passed every check when another session moves
    the service to S. The write waits on the row lock, reads the moved row,
    and answers as for a service it cannot see; nothing is applied."""
    w = await _world(client)
    created = await _create(client, w)
    service_id = uuid.UUID(created["id"])
    if write == "unlink":
        assert (await _link(client, w, created["id"], "own")).status_code == 201
    requests = {
        "update": ("PATCH", f"/v1/services/{service_id}", {"name": "renamed"}),
        "owner_move": ("PATCH", f"/v1/services/{service_id}", {"owner_group_id": str(w.c.id)}),
        "link": (
            "POST",
            f"/v1/services/{service_id}/projects",
            {"project_id": str(w.projects["child"].id)},
        ),
        "unlink": ("DELETE", f"/v1/services/{service_id}/projects/{w.projects['own'].id}", None),
    }
    method, path, body = requests[write]

    factory = await _factory(client)
    async with factory() as mover:
        if write == "unlink":
            # The linked project goes along, so the move itself is allowed.
            await mover.execute(
                sa.update(Project).where(Project.id == w.projects["own"].id).values(group_id=w.s.id)
            )
        await mover.execute(
            sa.update(Service).where(Service.id == service_id).values(owner_group_id=w.s.id)
        )
        task = asyncio.create_task(
            client.request(method, path, json=body, headers=_auth(w.users["admin"]))
        )
        assert await _blocked(task), (await task).text
        await mover.commit()
    answer = await task
    assert answer.status_code == 404, answer.text
    assert answer.json()["title"] == "Service Not Found"

    async with factory() as session:
        stored = (
            await session.execute(sa.select(Service).where(Service.id == service_id))
        ).scalar_one()
        assert stored.owner_group_id == w.s.id
        assert stored.name == created["name"]
        links = (
            (
                await session.execute(
                    sa.select(ServiceProject.project_id).where(
                        ServiceProject.service_id == service_id
                    )
                )
            )
            .scalars()
            .all()
        )
    assert list(links) == ([w.projects["own"].id] if write == "unlink" else [])


@pytest.mark.parametrize("change", ["archived", "moved_out"])
async def test_a_link_waits_for_a_concurrent_project_change_and_then_refuses(
    client: AsyncClient, enabled: None, change: str
) -> None:
    """The project is archived or moved out of the tree by another session
    after the link request started; the link waits on the project row and
    answers from the changed row."""
    w = await _world(client)
    created = await _create(client, w)
    project_id = w.projects["child"].id
    values: dict[str, Any] = (
        {"archived_at": sa.func.now()} if change == "archived" else {"group_id": w.s.id}
    )
    factory = await _factory(client)
    async with factory() as other:
        await other.execute(sa.update(Project).where(Project.id == project_id).values(**values))
        task = asyncio.create_task(_link(client, w, created["id"], "child"))
        assert await _blocked(task), (await task).text
        await other.commit()
    answer = await task
    if change == "archived":
        assert answer.status_code == 409, answer.text
        assert answer.json()["type"] == ARCHIVED_TYPE
    else:
        assert answer.status_code == 404, answer.text
        assert answer.json()["title"] == "Project Not Found"
    async with factory() as session:
        links = (
            await session.execute(
                sa.select(ServiceProject.id).where(
                    ServiceProject.service_id == uuid.UUID(created["id"])
                )
            )
        ).all()
    assert links == []


# ---------------------------------------------------------------------------
# History across an owner move
# ---------------------------------------------------------------------------


async def test_history_keeps_an_earlier_owner_groups_rows_to_that_group(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    factory = await _factory(client)
    async with factory() as session:
        both = await make_user(session)
        await make_membership(session, user=both, team=w.p, role="group_admin")
        await make_membership(session, user=both, team=w.s, role="group_admin")
        s_viewer = await make_user(session)
        await make_membership(session, user=s_viewer, team=w.s, role="viewer")

    async def patch(body: dict[str, Any], who: User) -> None:
        answer = await client.patch(f"/v1/services/{created['id']}", json=body, headers=_auth(who))
        assert answer.status_code == 200, answer.text

    await patch({"exposure": "internal"}, w.users["admin"])  # bound to P
    await patch({"owner_group_id": str(w.s.id)}, both)
    await patch({"exposure": "internet"}, both)  # bound to S

    async def history(who: User) -> dict[str, Any]:
        answer = await client.get(
            f"/v1/services/{created['id']}/history",
            params={"page_size": 1},
            headers=_auth(who),
        )
        assert answer.status_code == 200, answer.text
        page: dict[str, Any] = answer.json()
        return page

    # The admin of S only: the change made while P owned it, and the create,
    # are not theirs to read; the count says so too.
    page = await history(w.users["outsider"])
    assert page["total"] == 1
    assert [(e["exposure"], e["actor_user_id"]) for e in page["items"]] == [
        ("internet", str(both.id))
    ]
    # A viewer of S gets the row and not who made it.
    page = await history(s_viewer)
    assert page["total"] == 1
    assert page["items"][0]["actor_user_id"] is None
    # Someone who reaches both groups gets all three.
    assert (await history(both))["total"] == 3
    assert (await history(w.users["super"]))["total"] == 3


async def test_history_shows_the_actor_only_to_team_admin(
    client: AsyncClient, enabled: None
) -> None:
    w = await _world(client)
    created = await _create(client, w)
    for who, shown in (("viewer", False), ("developer", False), ("admin", True), ("super", True)):
        answer = await client.get(
            f"/v1/services/{created['id']}/history", headers=_auth(w.users[who])
        )
        [entry] = answer.json()["items"]
        expected = str(w.users["admin"].id) if shown else None
        assert entry["actor_user_id"] == expected, who


# ---------------------------------------------------------------------------
# Owner move removes stale links first
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["other_subtree", "other_organization"])
async def test_owner_move_removes_links_already_outside_the_tree(
    client: AsyncClient, enabled: None, where: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unit 3-14: a pruned link asks for a priority recompute under model p2.
    from services import finding_priority_store as store

    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(store, "request_recompute", lambda **kw: sent.append(kw))
    w = await _world(client)
    created = await _create(client, w)
    assert (await _link(client, w, created["id"], "child")).status_code == 201
    factory = await _factory(client)
    async with factory() as session:
        target = await make_team(session, organization=w.org)
        both = await make_user(session)
        await make_membership(session, user=both, team=w.p, role="group_admin")
        await make_membership(session, user=both, team=target, role="group_admin")
        link_id = (
            await session.execute(
                sa.select(ServiceProject.id).where(
                    ServiceProject.service_id == uuid.UUID(created["id"])
                )
            )
        ).scalar_one()
        if where == "other_subtree":
            new_group = w.s.id
        else:
            # Under P by path, in another organization.
            new_group = (await make_team(session, organization=w.other_org, parent=w.p)).id
        await session.execute(
            sa.update(Project)
            .where(Project.id == w.projects["child"].id)
            .values(group_id=new_group)
        )
        await session.commit()

    sent.clear()  # the link itself asked for one (unit 4-23)
    moved = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(target.id)},
        headers=_auth(both),
    )
    assert moved.status_code == 200, moved.text
    async with factory() as session:
        left = (
            await session.execute(
                sa.select(ServiceProject.id).where(
                    ServiceProject.service_id == uuid.UUID(created["id"])
                )
            )
        ).all()
    assert left == []
    rows = await _audit_rows(client, "service_projects", str(link_id))
    assert [r.action for r in rows] == ["create", "delete"]
    assert rows[1].group_id == w.p.id  # bound to the group that owned it
    assert rows[1].actor_user_id == both.id
    assert sent == [
        {"project_ids": [w.projects["child"].id], "check_types": None, "cause": "service_link"}
    ]


async def test_owner_move_keeps_links_inside_the_tree(client: AsyncClient, enabled: None) -> None:
    """Only stale links are removed: a link still inside the owner's tree
    keeps the move refused (409), and stays."""
    w = await _world(client)
    created = await _create(client, w)
    assert (await _link(client, w, created["id"], "child")).status_code == 201
    answer = await client.patch(
        f"/v1/services/{created['id']}",
        json={"owner_group_id": str(w.s.id)},
        headers=_auth(w.users["super"]),
    )
    assert answer.status_code == 409
    detail = (await _detail(client, w, created["id"])).json()
    assert _linked_ids(detail) == {str(w.projects["child"].id)}
