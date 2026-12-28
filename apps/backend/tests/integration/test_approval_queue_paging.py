# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Paging of ``GET /v1/transition-approvals`` and ``GET /v1/change-requests``,
and the names a change request carries.

The names are checked against the APIs that already show them: a name is in the
answer exactly when the same reader gets it from ``/v1/groups``,
``/v1/projects``, ``/v1/services`` or the group's member list.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, update

from models import FindingException, Membership, Project, TransitionApproval, User
from models.change_request import ChangeRequest
from models.service import Service
from tests._change_requests import World, principal, seed_world
from tests._helpers import make_membership, make_project, make_team, make_user
from tests.integration.test_change_requests import (  # noqa: F401
    _bearer,
    _factory,
    _migrate_once,
    app,
    client,
    enabled,
)

pytestmark = pytest.mark.integration

QUEUE = "/v1/transition-approvals"
CHANGES = "/v1/change-requests"
START = datetime(2026, 1, 1, tzinfo=UTC)


async def _changes(session: Any, world: World, count: int, **values: Any) -> list[ChangeRequest]:
    """*count* requests, two at each moment, so the order needs its tie-break."""
    rows = [
        ChangeRequest(
            **{
                "id": uuid.uuid4(),
                "organization_id": world.org.id,
                "group_id": world.group.id,
                "target_kind": "gate_policy",
                "target_id": uuid.uuid4(),
                "target_key": "",
                "payload": {},
                "base_revision": 0,
                "classification": "loosening",
                "requested_by_user_id": world.requester.id,
                "created_at": START + timedelta(minutes=n // 2),
                "expires_at": datetime.now(UTC) + timedelta(days=14),
                **values,
            }
        )
        for n in range(count)
    ]
    session.add_all(rows)
    await session.commit()
    return sorted(rows, key=lambda row: (row.created_at, row.id))


async def _approvals(session: Any, world: World, count: int) -> list[TransitionApproval]:
    project = await make_project(session, team=world.group)
    rows = []
    for n in range(count):
        exception = FindingException(
            id=uuid.uuid4(),
            project_id=project.id,
            scope_kind="path_pattern",
            check_type="sast",
            path_pattern=f"src/{n}/**",
            justification="reviewed by the team",
            decision_kind="accept",
            requested_by_user_id=world.requester.id,
            expires_on=(datetime.now(UTC) + timedelta(days=30)).date(),
        )
        session.add(exception)
        await session.flush()
        rows.append(
            TransitionApproval(
                id=uuid.uuid4(),
                exception_id=exception.id,
                team_id=world.group.id,
                target_status="approved",
                justification="reviewed by the team",
                requested_by_user_id=world.requester.id,
                created_at=START + timedelta(minutes=n // 2),
            )
        )
    session.add_all(rows)
    await session.commit()
    return sorted(rows, key=lambda row: (row.created_at, row.id))


@pytest.fixture
def findings_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


@pytest.mark.parametrize(("route", "seed"), [(QUEUE, _approvals), (CHANGES, _changes)])
async def test_the_pages_hold_every_request_once_and_in_order(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
    findings_on: None,
    route: str,
    seed: Any,
) -> None:
    async with _factory(client)() as session:
        world = await seed_world(session)
        expected = [str(row.id) for row in await seed(session, world, 7)]

    async def read(reader: User, **params: Any) -> dict[str, Any]:
        response = await client.get(route, params=params, headers=_bearer(reader))
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        return body

    pages = [await read(world.viewer, page=n, page_size=3) for n in (1, 2, 3, 4)]
    assert [len(page["items"]) for page in pages] == [3, 3, 1, 0]
    assert [item["id"] for page in pages for item in page["items"]] == expected
    # The whole queue, on every page and past the end.
    assert {page["total"] for page in pages} == {7}
    assert [(page["page"], page["page_size"]) for page in pages] == [(n, 3) for n in (1, 2, 3, 4)]

    whole = await read(world.viewer)
    assert [item["id"] for item in whole["items"]] == expected
    assert (whole["page"], whole["page_size"], whole["total"]) == (1, 50, 7)

    # Another group's reader is told of none, in the count as in the rows.
    hidden = await read(world.sibling_admin, page_size=3)
    assert (hidden["items"], hidden["total"]) == ([], 0)


@pytest.mark.parametrize("route", [QUEUE, CHANGES])
@pytest.mark.parametrize(
    "params", [{"page": 0}, {"page": 1_000_001}, {"page_size": 0}, {"page_size": 201}]
)
async def test_a_page_outside_the_bounds_is_refused(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
    route: str,
    params: dict[str, int],
) -> None:
    async with _factory(client)() as session:
        world = await seed_world(session)
    response = await client.get(route, params=params, headers=_bearer(world.viewer))
    assert response.status_code == 422
    assert next(iter(params)) in response.text


async def test_deciding_the_first_page_brings_the_next_ones_forward(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
) -> None:
    """A client that reads the same page again after a decision misses none."""
    async with _factory(client)() as session:
        world = await seed_world(session)
        expected = [str(row.id) for row in await _changes(session, world, 5)]
    seen: list[str] = []
    while True:
        body = (
            await client.get(
                CHANGES,
                params={"state": "pending", "page_size": 2},
                headers=_bearer(world.approver),
            )
        ).json()
        if not body["items"]:
            break
        assert body["total"] == 5 - len(seen)
        first = body["items"][0]["id"]
        decided = await client.post(
            f"{CHANGES}/{first}/decision", json={"approve": False}, headers=_bearer(world.approver)
        )
        assert decided.status_code == 200, decided.text
        seen.append(first)
    assert seen == expected


async def test_the_queue_carries_the_oldest_change_requests_and_their_count(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _factory(client)() as session:
        world = await seed_world(session)
        expected = [str(row.id) for row in await _changes(session, world, 53)]
        await _changes(
            session, world, 1, state="rejected", closed_at=datetime.now(UTC), created_at=START
        )
    for page in (1, 2):
        body = (
            await client.get(QUEUE, params={"page": page}, headers=_bearer(world.viewer))
        ).json()
        assert [row["id"] for row in body["change_requests"]] == expected[:50]
        assert body["change_requests_total"] == 53
        assert body["total"] == 0

    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    body = (await client.get(QUEUE, headers=_bearer(world.viewer))).json()
    assert set(body) == {"items", "total", "page", "page_size"}


# --- names -------------------------------------------------------------------

READERS = ("viewer", "developer", "approver", "parent", "both", "super_admin")


@pytest.mark.parametrize("services", ["true", "false"])
@pytest.mark.parametrize("cascade", ["true", "false"])
@pytest.mark.parametrize("state", ["pending", "rejected"])
@pytest.mark.parametrize("where", ["here", "moved"])
async def test_a_name_is_shown_only_to_who_can_already_read_it(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    where: str,
    state: str,
    cascade: str,
    services: str,
) -> None:
    """``moved``: the project and the service went to another group after the
    request, and the requester left; the request stays with the first group."""
    monkeypatch.setenv("SERVICES_ENABLED", services)
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", cascade)
    async with _factory(client)() as session:
        world = await seed_world(session)
        parent = await make_team(session, organization=world.org)
        group = await make_team(session, organization=world.org, parent=parent)
        away = await make_team(session, organization=world.org)
        readers: dict[str, User] = {"super_admin": world.super_admin}
        for name, role in (
            ("viewer", "viewer"),
            ("developer", "developer"),
            ("approver", "group_admin"),
            ("requester", "group_admin"),
            ("both", "developer"),
        ):
            readers[name] = await make_user(session)
            await make_membership(session, user=readers[name], team=group, role=role)
        await make_membership(session, user=readers["both"], team=away, role="viewer")
        for name in ("parent", "parent_requester"):
            readers[name] = await make_user(session)
            await make_membership(session, user=readers[name], team=parent, role="group_admin")

        project = await make_project(session, team=group)
        service = Service(
            id=uuid.uuid4(),
            organization_id=world.org.id,
            owner_group_id=group.id,
            name=f"service-{uuid.uuid4().hex[:8]}",
        )
        session.add(service)
        await session.commit()
        closed = {"state": state, "closed_at": None if state == "pending" else datetime.now(UTC)}
        shapes: list[dict[str, Any]] = [
            {"target_kind": "check_policy", "target_id": group.id, "target_key": "sast"},
            {"target_kind": "gate_policy", "target_id": group.id},
            {"target_kind": "not_applicable", "target_id": project.id, "target_key": "sast"},
            {"target_kind": "baseline_key", "target_id": project.id, "target_key": "sast"},
            {"target_kind": "service_attribute", "target_id": service.id},
            {
                "target_kind": "service_link",
                "target_id": service.id,
                "target_key": str(project.id),
                "payload": {"project_id": str(project.id)},
            },
        ]
        rows = []
        for n, shape in enumerate(shapes):
            asker = readers["parent_requester" if n % 2 else "requester"]
            rows += await _changes(
                session,
                world,
                1,
                group_id=group.id,
                requested_by_user_id=asker.id,
                **closed,
                **shape,
            )
        if where == "moved":
            await session.execute(
                update(Project).where(Project.id == project.id).values(group_id=away.id)
            )
            await session.execute(
                update(Service).where(Service.id == service.id).values(owner_group_id=away.id)
            )
            await session.execute(
                delete(Membership).where(Membership.user_id == readers["requester"].id)
            )
            await session.commit()

    async def name_at(path: str, reader: User) -> str | None:
        response = await client.get(path, headers=_bearer(reader))
        return response.json()["name"] if response.status_code == 200 else None

    seen_names = 0
    for reader_name in READERS:
        reader = readers[reader_name]
        listed = await client.get(
            CHANGES, params={"state": state, "page_size": 200}, headers=_bearer(reader)
        )
        ours = {row.id for row in rows}
        items = {
            uuid.UUID(item["id"]): item
            for item in listed.json()["items"]
            if uuid.UUID(item["id"]) in ours
        }
        if reader_name == "parent" and cascade == "false":
            assert items == {}
            continue
        if reader_name == "super_admin":
            # Sees every organization's requests; ours need not be on one page.
            items = {}
            for row in rows:
                one = await client.get(f"{CHANGES}/{row.id}", headers=_bearer(reader))
                items[row.id] = one.json()
        assert set(items) == ours

        members = await client.get(f"/v1/groups/{group.id}/members", headers=_bearer(reader))
        people = (
            {
                entry["user_id"]: entry["full_name"] or entry["email"]
                for entry in members.json()["direct"] + members.json()["inherited"]
            }
            if members.status_code == 200
            else {}
        )
        known = {
            "group": await name_at(f"/v1/groups/{group.id}", reader),
            "project": await name_at(f"/v1/projects/{project.id}", reader),
            "service": await name_at(f"/v1/services/{service.id}", reader),
        }
        for row in rows:
            item = items[row.id]
            source = {
                "check_policy": "group",
                "gate_policy": "group",
                "service_attribute": "service",
                "service_link": "service",
            }.get(row.target_kind, "project")
            at = (reader_name, row.target_kind)
            assert item["target_name"] == known[source], at
            linked = known["project"] if row.target_kind == "service_link" else None
            assert item["target_project_name"] == linked, at
            assert item["requested_by_name"] == people.get(str(row.requested_by_user_id)), at
            one = await client.get(f"{CHANGES}/{row.id}", headers=_bearer(reader))
            assert one.json() == item, at
            seen_names += sum(
                item[key] is not None
                for key in ("target_name", "target_project_name", "requested_by_name")
            )
    # The comparison is not of nothing with nothing.
    assert seen_names > 0


async def test_an_organization_wide_request_names_nobody(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
) -> None:
    async with _factory(client)() as session:
        world = await seed_world(session)
        rows = await _changes(
            session, world, 1, group_id=None, target_kind="org_setting", target_id=world.org.id
        )
    response = await client.get(f"{CHANGES}/{rows[0].id}", headers=_bearer(world.super_admin))
    body = response.json()
    assert [body[k] for k in ("target_name", "target_project_name", "requested_by_name")] == [
        None
    ] * 3


async def test_the_names_cost_the_same_for_one_request_and_for_many(
    client: AsyncClient,  # noqa: F811
    enabled: None,  # noqa: F811
) -> None:
    from sqlalchemy import event

    from services.change_request_names import names_of

    async with _factory(client)() as session:
        world = await seed_world(session)
        rows = []
        for _ in range(12):
            project = await make_project(session, team=world.group)
            rows += await _changes(
                session, world, 1, target_kind="not_applicable", target_id=project.id
            )
        rows += await _changes(session, world, 1, target_id=world.group.id)
        reader = await principal(session, world.approver)
        statements: list[str] = []
        bind = session.get_bind()
        engine = getattr(bind, "sync_engine", bind)

        def _count(_c: Any, _cur: Any, sql: str, *_: Any) -> None:
            statements.append(sql)

        event.listen(engine, "before_cursor_execute", _count)
        try:
            names = await names_of(session, reader, rows)
        finally:
            event.remove(engine, "before_cursor_execute", _count)
    assert all(names[row.id].target_name for row in rows)
    assert len(statements) == 3  # groups, projects, requesters
