# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deployment records (stage 3, unit 3-14) through the real app, on
PostgreSQL and Redis.

What it pins:

* the switch: with either ``DEPLOYMENT_RECORDS_ENABLED`` or
  ``SERVICES_ENABLED`` off both routes answer what an unknown path answers,
  before authentication, and leave the document;
* the write: the order of refusals (404 project, 403 role or read-only key,
  429 before the body, 413 and 422 body, 404 service, 409 archived, not
  linked or ambiguous, 422 foreign scan); a key whose scope does not cover
  the project gets the project's 404; a session stores source ``human`` and
  the user, a key ``ci`` and the key; the row's audit entry names the
  project's group; a production record asks for a priority recompute and a
  non-production one does not;
* the read: 404 for a service the caller cannot see; only the current
  record of each project and environment unless ``current_only=false``;
  records of a project the caller cannot see, or no longer linked, are left
  out; ``resolved_scan_ids`` follows the reported scan and label.

Every assertion about a write reads committed rows through a session that
did not write them (hardening rule 6).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

from core.security import create_access_token
from models import AuditLog, Project, User
from models.deployment_record import DeploymentRecord
from services import deployment_records as records
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests._security_check_upload import isolate_limit_counters, issue_key

pytestmark = pytest.mark.integration

PROBLEM_JSON = "application/problem+json"
ERRORS = "https://docs.trustedoss.io/errors/"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
def on(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Both switches on; the recompute requests the write sends."""
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    # The requests under test are the record's own; the world's service links
    # would add theirs while stored priorities are on.
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    sent: list[dict[str, Any]] = []
    import services.finding_priority_store as store

    monkeypatch.setattr(store, "request_recompute", lambda **kw: sent.append(kw))
    return sent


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


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class World:
    """Group P with projects own and second, sibling group S with project
    sibling. People of P: admin, developer, viewer; outsider is admin of S.
    Service svc (owned by P) holds own and second."""

    org: Any
    p: Any
    s: Any
    users: dict[str, User]
    projects: dict[str, Project]
    service: str


async def _world(client: AsyncClient) -> World:
    w = World()
    factory = await _factory(client)
    async with factory() as session:
        w.org = org = await make_organization(session)
        w.p = await make_team(session, organization=org)
        w.s = await make_team(session, organization=org)
        w.users = {}
        for name, group, role in (
            ("admin", w.p, "group_admin"),
            ("developer", w.p, "developer"),
            ("viewer", w.p, "viewer"),
            ("outsider", w.s, "group_admin"),
        ):
            user = await make_user(session)
            await make_membership(session, user=user, team=group, role=role)
            w.users[name] = user
        w.projects = {
            "own": await make_project(session, team=w.p),
            "second": await make_project(session, team=w.p),
            "sibling": await make_project(session, team=w.s),
        }
    w.service = await _service(client, w, "svc")
    for name in ("own", "second"):
        await _link(client, w, w.service, name)
    return w


async def _service(client: AsyncClient, w: World, name: str) -> str:
    response = await client.post(
        "/v1/services",
        json={"owner_group_id": str(w.p.id), "name": f"{name}-{uuid.uuid4().hex[:8]}"},
        headers=_auth(w.users["admin"]),
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def _link(client: AsyncClient, w: World, service_id: str, project: str) -> None:
    response = await client.post(
        f"/v1/services/{service_id}/projects",
        json={"project_id": str(w.projects[project].id)},
        headers=_auth(w.users["admin"]),
    )
    assert response.status_code == 201, response.text


async def _report(
    client: AsyncClient,
    w: World,
    *,
    project: str = "own",
    who: str = "developer",
    headers: dict[str, str] | None = None,
    **body: Any,
):
    payload: dict[str, Any] = {
        "service_id": w.service,
        "environment": "production",
        "release_label": "v1",
        **body,
    }
    payload = {k: v for k, v in payload.items() if v is not None}
    return await client.post(
        f"/v1/projects/{w.projects[project].id}/deployments",
        json=payload,
        headers=headers or _auth(w.users[who]),
    )


def _problem(response: Any, status: int, type_: str | None = None) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    body: dict[str, Any] = response.json()
    if type_ is not None:
        assert body["type"] == type_
    return body


async def _rows(client: AsyncClient, project_id: uuid.UUID) -> list[DeploymentRecord]:
    factory = await _factory(client)
    async with factory() as session:
        result = await session.execute(
            sa.select(DeploymentRecord)
            .where(DeploymentRecord.project_id == project_id)
            .order_by(DeploymentRecord.reported_at, DeploymentRecord.id)
        )
        return list(result.scalars())


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("services", "deployments"), [(None, None), ("true", None), (None, "true")]
)
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", f"/v1/projects/{uuid.uuid4()}/deployments"),
        ("GET", f"/v1/services/{uuid.uuid4()}/deployments"),
        ("GET", f"/v1/services/{uuid.uuid4()}/deployments/"),
        ("PUT", f"/v1/services/{uuid.uuid4()}/deployments"),
    ],
)
async def test_off_every_route_is_an_unknown_path(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    services: str | None,
    deployments: str | None,
    method: str,
    path: str,
) -> None:
    for name, value in (
        ("SERVICES_ENABLED", services),
        ("DEPLOYMENT_RECORDS_ENABLED", deployments),
    ):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    unknown = await client.request(method, f"/v1/no-such-{uuid.uuid4().hex}")
    response = await client.request(method, path, json={})
    assert response.status_code == 404
    drop = ("instance", "request_id")
    assert {k: v for k, v in response.json().items() if k not in drop} == {
        k: v for k, v in unknown.json().items() if k not in drop
    }

    paths = client._transport.app.openapi()["paths"]  # type: ignore[attr-defined]
    assert not [p for p in paths if p.endswith("/deployments")]


async def test_on_the_document_holds_both_routes(client: AsyncClient, on: Any) -> None:
    paths = client._transport.app.openapi()["paths"]  # type: ignore[attr-defined]
    assert set(paths["/v1/projects/{project_id}/deployments"]) == {"post"}
    assert set(paths["/v1/services/{service_id}/deployments"]) == {"get"}
    body = paths["/v1/projects/{project_id}/deployments"]["post"]["requestBody"]
    assert "environment" in body["content"]["application/json"]["schema"]["properties"]


# ---------------------------------------------------------------------------
# The write
# ---------------------------------------------------------------------------


async def test_a_person_reports_and_the_row_is_stored_as_reported(
    client: AsyncClient, on: list[dict[str, Any]]
) -> None:
    w = await _world(client)
    response = await _report(client, w, release_label="  v1.2 ")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["source"] == "human"
    assert body["reported_by_user_id"] == str(w.users["developer"].id)
    assert body["reported_by_api_key_prefix"] is None
    assert body["current"] is True
    assert body["resolved_scan_ids"] == []
    [row] = await _rows(client, w.projects["own"].id)
    assert (row.source, row.environment, row.release_label) == ("human", "production", "v1.2")
    assert row.reported_by_user_id == w.users["developer"].id
    assert row.reported_by_api_key_id is None
    assert on == [{"project_ids": [w.projects["own"].id], "cause": "deployment_record"}]

    factory = await _factory(client)
    async with factory() as session:
        [audit] = (
            await session.execute(
                sa.select(AuditLog).where(
                    AuditLog.target_table == "deployment_records",
                    AuditLog.target_id == str(row.id),
                )
            )
        ).scalars()
    assert audit.action == "create"
    assert audit.actor_user_id == w.users["developer"].id
    assert audit.team_id == w.p.id


async def test_a_non_production_record_asks_for_no_recompute(
    client: AsyncClient, on: list[dict[str, Any]]
) -> None:
    w = await _world(client)
    response = await _report(client, w, environment="non_production")
    assert response.status_code == 201, response.text
    assert on == []


async def test_a_key_reports_as_ci_and_by_service_name(
    client: AsyncClient, on: list[dict[str, Any]]
) -> None:
    w = await _world(client)
    factory = await _factory(client)
    key_id, token = await issue_key(
        factory, issuer=w.users["developer"], project_id=w.projects["own"].id
    )
    async with factory() as session:
        name = (
            await session.execute(
                sa.text("SELECT name FROM services WHERE id = :id"), {"id": w.service}
            )
        ).scalar_one()
    response = await _report(
        client, w, headers=_bearer(token), service_id=None, service=name, release_label="r9"
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["source"] == "ci"
    assert body["reported_by_user_id"] is None
    assert body["reported_by_api_key_prefix"] == token[: len(body["reported_by_api_key_prefix"])]
    [row] = await _rows(client, w.projects["own"].id)
    assert (row.source, row.reported_by_api_key_id, row.reported_by_user_id) == (
        "ci",
        key_id,
        None,
    )


async def test_a_key_outside_its_scope_gets_the_projects_404(client: AsyncClient, on: Any) -> None:
    w = await _world(client)
    factory = await _factory(client)
    _key, token = await issue_key(
        factory, issuer=w.users["developer"], project_id=w.projects["second"].id
    )
    hidden = await _report(client, w, headers=_bearer(token))
    absent = await client.post(
        f"/v1/projects/{uuid.uuid4()}/deployments",
        json={"service_id": w.service, "environment": "production", "release_label": "v1"},
        headers=_bearer(token),
    )
    hidden_body, absent_body = _problem(hidden, 404), _problem(absent, 404)
    assert (hidden_body["type"], hidden_body["title"]) == (
        absent_body["type"],
        absent_body["title"],
    )
    assert await _rows(client, w.projects["own"].id) == []


async def test_a_read_only_key_is_refused_with_403(client: AsyncClient, on: Any) -> None:
    w = await _world(client)
    factory = await _factory(client)
    _key, token = await issue_key(
        factory,
        issuer=w.users["developer"],
        project_id=w.projects["own"].id,
        breadth="read_only",
    )
    _problem(await _report(client, w, headers=_bearer(token)), 403)
    assert await _rows(client, w.projects["own"].id) == []


async def test_the_order_of_refusals(client: AsyncClient, on: Any) -> None:
    w = await _world(client)
    # 404 before 403: the outsider cannot see the project, even with a bad body.
    _problem(await _report(client, w, who="outsider", environment="x"), 404)
    # 403 before the body.
    _problem(await _report(client, w, who="viewer", environment="x"), 403)
    # 422 body, before the service.
    bad = _problem(
        await _report(client, w, environment="staging", service_id=str(uuid.uuid4())),
        422,
        ERRORS + "deployment-record-invalid",
    )
    assert bad["errors"]
    _problem(await _report(client, w, release_label=None), 422)
    _problem(await _report(client, w, service="x"), 422)
    _problem(await _report(client, w, unknown="x"), 422)
    # 404 service before 409 and the scan.
    _problem(await _report(client, w, service_id=str(uuid.uuid4()), scan_id=str(uuid.uuid4())), 404)
    # 409 not linked before the scan.
    unlinked = await _service(client, w, "unlinked")
    _problem(
        await _report(client, w, service_id=unlinked, scan_id=str(uuid.uuid4())),
        409,
        records.CONFLICT_NOT_LINKED,
    )
    # 422 foreign scan last.
    factory = await _factory(client)
    async with factory() as session:
        foreign = await make_scan(session, project=w.projects["second"], status="succeeded")
    _problem(
        await _report(client, w, scan_id=str(foreign.id)),
        422,
        ERRORS + "deployment-scan-not-found",
    )
    assert await _rows(client, w.projects["own"].id) == []


async def test_a_body_larger_than_the_cap_is_413(client: AsyncClient, on: Any) -> None:
    w = await _world(client)
    response = await client.post(
        f"/v1/projects/{w.projects['own'].id}/deployments",
        content=json.dumps({"service_id": w.service, "pad": "x" * 20000}),
        headers={**_auth(w.users["developer"]), "Content-Type": "application/json"},
    )
    _problem(response, 413)


async def test_an_archived_project_is_409(client: AsyncClient, on: Any) -> None:
    w = await _world(client)
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            sa.update(Project)
            .where(Project.id == w.projects["own"].id)
            .values(archived_at=sa.func.now())
        )
        await session.commit()
    _problem(await _report(client, w), 409, records.CONFLICT_PROJECT_ARCHIVED)


async def test_two_linked_services_of_one_name_are_409(client: AsyncClient, on: Any) -> None:
    w = await _world(client)
    factory = await _factory(client)
    async with factory() as session:
        child = await make_team(session, organization=w.org, parent=w.p)
        w.projects["child"] = await make_project(session, team=child)
    name = f"twin-{uuid.uuid4().hex[:8]}"
    ids = []
    for group in (w.p, child):
        response = await client.post(
            "/v1/services",
            json={"owner_group_id": str(group.id), "name": name},
            headers=_auth(w.users["admin"]),
        )
        assert response.status_code == 201, response.text
        ids.append(response.json()["id"])
        await _link(client, w, ids[-1], "child")
    _problem(
        await _report(client, w, project="child", service_id=None, service=name),
        409,
        records.CONFLICT_SERVICE_AMBIGUOUS,
    )
    # By id, either one is taken.
    response = await _report(client, w, project="child", service_id=ids[1])
    assert response.status_code == 201, response.text


@pytest.mark.parametrize("principal", ["jwt", "key"])
async def test_the_rate_limit_answers_before_the_body(
    client: AsyncClient,
    on: Any,
    monkeypatch: pytest.MonkeyPatch,
    principal: str,
) -> None:
    from core.ratelimit import limiter

    isolate_limit_counters(monkeypatch)
    monkeypatch.setattr(limiter, "enabled", True)
    monkeypatch.setattr(records, "security_check_upload_rate_limit", lambda: "2/minute")
    w = await _world(client)
    if principal == "key":
        _key, token = await issue_key(
            await _factory(client), issuer=w.users["developer"], project_id=w.projects["own"].id
        )
        headers = _bearer(token)
    else:
        headers = _auth(w.users["developer"])
    for _ in range(2):
        assert (await _report(client, w, headers=headers)).status_code == 201
    refused = await _report(client, w, headers=headers, environment="not-even-valid")
    _problem(refused, 429, ERRORS + "deployment-record-rate-limited")
    assert 1 <= int(refused.headers["retry-after"]) <= 60
    # Another principal has its own budget.
    other = await _report(client, w, who="admin")
    assert other.status_code == 201, other.text


# ---------------------------------------------------------------------------
# The read
# ---------------------------------------------------------------------------


async def _list(
    client: AsyncClient, w: World, who: str = "viewer", service: str | None = None, **params: Any
):
    return await client.get(
        f"/v1/services/{service or w.service}/deployments",
        params=params,
        headers=_auth(w.users[who]),
    )


async def test_the_list_shows_current_records_and_the_history_on_request(
    client: AsyncClient, on: Any
) -> None:
    w = await _world(client)
    for label in ("v1", "v2"):
        assert (await _report(client, w, release_label=label)).status_code == 201
    assert (await _report(client, w, environment="non_production")).status_code == 201
    assert (await _report(client, w, project="second", release_label="b1")).status_code == 201

    current = await _list(client, w)
    assert current.status_code == 200, current.text
    items = current.json()["items"]
    assert sorted(
        (i["project_name"] == w.projects["own"].name, i["environment"], i["release_label"])
        for i in items
    ) == [
        (False, "production", "b1"),
        (True, "non_production", "v1"),
        (True, "production", "v2"),
    ]
    assert all(i["current"] for i in items)
    assert current.json()["total"] == 3

    history = (await _list(client, w, current_only="false")).json()
    assert history["total"] == 4
    assert [
        i["current"]
        for i in history["items"]
        if i["release_label"] == "v1" and i["environment"] == "production"
    ] == [False]

    narrowed = (
        await _list(client, w, environment="production", project_id=str(w.projects["own"].id))
    ).json()
    assert [i["release_label"] for i in narrowed["items"]] == ["v2"]


async def test_a_hidden_service_is_404_and_hidden_projects_are_left_out(
    client: AsyncClient, on: Any
) -> None:
    w = await _world(client)
    assert (await _report(client, w)).status_code == 201
    _problem(await _list(client, w, who="outsider"), 404)
    _problem(await _list(client, w, service=str(uuid.uuid4())), 404)

    # A link removed: the record stays, the list leaves it out.
    response = await client.delete(
        f"/v1/services/{w.service}/projects/{w.projects['own'].id}",
        headers=_auth(w.users["admin"]),
    )
    assert response.status_code == 204, response.text
    assert (await _list(client, w)).json()["items"] == []
    assert len(await _rows(client, w.projects["own"].id)) == 1


async def test_resolved_scans_follow_the_reported_scan_and_label(
    client: AsyncClient, on: Any
) -> None:
    w = await _world(client)
    factory = await _factory(client)
    own = w.projects["own"]
    async with factory() as session:
        named = await make_scan(session, project=own, status="succeeded")
        labelled = await make_scan(
            session, project=own, status="succeeded", scan_metadata={"release": " r7 "}
        )
        await make_scan(session, project=own, status="failed", scan_metadata={"release": "r7"})
        await make_scan(
            session,
            project=w.projects["second"],
            status="succeeded",
            scan_metadata={"release": "r7"},
        )
    response = await _report(client, w, scan_id=str(named.id), release_label="r7")
    assert response.status_code == 201, response.text
    assert set(response.json()["resolved_scan_ids"]) == {str(named.id), str(labelled.id)}
    [listed] = (await _list(client, w)).json()["items"]
    assert set(listed["resolved_scan_ids"]) == {str(named.id), str(labelled.id)}
    assert listed["scan_id"] == str(named.id) and listed["release_label"] == "r7"


# ---------------------------------------------------------------------------
# The credential judged again after the body (security review, low)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "status"),
    [("nothing", 201), ("revoked", 401), ("narrowed", 403), ("demoted", 403)],
)
async def test_a_key_changed_while_the_body_arrives_stores_nothing(
    client: AsyncClient, on: Any, change: str, status: int
) -> None:
    from datetime import UTC, datetime

    from models import APIKey, Membership
    from tests._security_check_upload import BodyProbe

    w = await _world(client)
    factory = await _factory(client)
    key_id, token = await issue_key(
        factory, issuer=w.users["developer"], project_id=w.projects["own"].id
    )

    async def meanwhile() -> None:
        async with factory() as session:
            if change == "revoked":
                await session.execute(
                    sa.update(APIKey)
                    .where(APIKey.id == key_id)
                    .values(revoked_at=datetime.now(tz=UTC))
                )
            elif change == "narrowed":
                await session.execute(
                    sa.update(APIKey)
                    .where(APIKey.id == key_id)
                    .values(permission_breadth="read_only")
                )
            elif change == "demoted":
                await session.execute(
                    sa.update(Membership)
                    .where(Membership.user_id == w.users["developer"].id)
                    .values(role="viewer")
                )
            await session.commit()

    body = json.dumps(
        {"service_id": w.service, "environment": "production", "release_label": "v1"}
    ).encode()
    probe = BodyProbe(body, chunk=8, on_start=meanwhile)
    response = await client.post(
        f"/v1/projects/{w.projects['own'].id}/deployments",
        content=probe.stream(),
        headers={**_bearer(token), "Content-Type": "application/json"},
    )
    assert probe.errors == []
    assert probe.served == len(body)
    assert response.status_code == status, response.text
    rows = await _rows(client, w.projects["own"].id)
    assert len(rows) == (1 if status == 201 else 0)


# ---------------------------------------------------------------------------
# An unlink asks for a recompute (security review, medium)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("services_switch", "sent"), [("true", True), (None, False)])
async def test_an_unlink_asks_for_a_recompute_under_model_p2(
    client: AsyncClient,
    on: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    services_switch: str | None,
    sent: bool,
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    w = await _world(client)
    assert (await _report(client, w)).status_code == 201
    on.clear()
    from services import priority_debt

    # Model p2 needs both switches; the unlink route itself needs services,
    # so the "off" case reads the model the hook sees with services off.
    if services_switch is None:
        monkeypatch.setattr(priority_debt, "deployment_priority_enabled", lambda: False)
    response = await client.delete(
        f"/v1/services/{w.service}/projects/{w.projects['own'].id}",
        headers=_auth(w.users["admin"]),
    )
    assert response.status_code == 204, response.text
    expected = [
        {"project_ids": [w.projects["own"].id], "check_types": None, "cause": "service_link"}
    ]
    assert on == (expected if sent else [])


async def test_a_production_report_and_a_link_change_mark_the_pairs(
    client: AsyncClient, on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit 4-23: in the transaction of the change, before the recompute it
    asks for; a non-production report changes no input."""
    from services import deployment_records

    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    marked: list[Any] = []
    monkeypatch.setattr(
        deployment_records, "deployment_inputs_changed", lambda _s, ids: marked.append(list(ids))
    )
    w = await _world(client)
    own = w.projects["own"].id
    marked.clear()
    assert (await _report(client, w, environment="non_production")).status_code == 201
    assert marked == []
    assert (await _report(client, w)).status_code == 201
    assert marked == [[own]]
    admin = _auth(w.users["admin"])
    path = f"/v1/services/{w.service}/projects"
    assert (await client.delete(f"{path}/{own}", headers=admin)).status_code == 204
    assert marked == [[own]] * 2
    on.clear()
    linked = await client.post(path, json={"project_id": str(own)}, headers=admin)
    assert linked.status_code == 201, linked.text
    assert marked == [[own]] * 3
    assert [c["cause"] for c in on] == ["service_link"]
