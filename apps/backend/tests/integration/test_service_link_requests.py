# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Links and unlinks that lower a project's service tier (D3-9,
``service_link``), on a real database.

The bypass the PR #858 review found: under ``loosening_only`` a Team Admin
creates a low-ranked service, links another service's project to it and
unlinks it from the exposed one, and the project's tier drops with nobody
approving. Now the unlink opens a request; a link or unlink that lowers
nothing applies directly; ``off`` is as before.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select, text, update

from models import Team
from models.change_request import ChangeRequest
from models.service import Service, ServiceProject
from services import service_link_changes
from services.service_link_changes import LoweredProject, ReparentLowering
from tests._db_required import migrate_to_head
from tests._existing_policy_writes import bearer, factory_of
from tests._helpers import make_membership, make_project, make_user
from tests._service_attribute_writes import (
    ServiceWorld,
    decide,
    patch,
    seed_service_world,
    set_approval,
    withdraw,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture(autouse=True)
def _switches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")


def _problem(response: Response, status: int, reason: str) -> None:
    assert response.status_code == status, response.text
    assert response.json().get("reason") == reason, response.json()


async def _low_service(client: AsyncClient, x: ServiceWorld, name: str = "sandbox") -> uuid.UUID:
    """A service of ``child``, internal and non-production, made directly."""
    created = await client.post(
        "/v1/services",
        json={
            "owner_group_id": str(x.w.child.id),
            "name": name,
            "exposure": "internal",
            "environment": "non_production",
        },
        headers=bearer(x.w.child_admin),
    )
    assert created.status_code == 201, created.text
    return uuid.UUID(created.json()["id"])


async def _link(
    client: AsyncClient, user: Any, service_id: uuid.UUID, project_id: uuid.UUID, **body: Any
) -> Response:
    return await client.post(
        f"/v1/services/{service_id}/projects",
        json={"project_id": str(project_id), **body},
        headers=bearer(user),
    )


async def _unlink(
    client: AsyncClient, user: Any, service_id: uuid.UUID, project_id: uuid.UUID, **params: Any
) -> Response:
    return await client.delete(
        f"/v1/services/{service_id}/projects/{project_id}", params=params, headers=bearer(user)
    )


async def _linked(client: AsyncClient, project_id: uuid.UUID) -> set[uuid.UUID]:
    async with factory_of(client)() as session:
        rows = await session.execute(
            select(ServiceProject.service_id).where(ServiceProject.project_id == project_id)
        )
        return set(rows.scalars())


async def _requests(client: AsyncClient) -> list[ChangeRequest]:
    async with factory_of(client)() as session:
        rows = await session.execute(
            select(ChangeRequest)
            .where(ChangeRequest.target_kind == "service_link")
            .order_by(ChangeRequest.created_at)
        )
        return list(rows.scalars())


async def _new_project(client: AsyncClient, x: ServiceWorld) -> uuid.UUID:
    async with factory_of(client)() as session:
        project = await make_project(session, team=x.w.empty)
        return project.id


async def _bypass_until_the_unlink(client: AsyncClient, x: ServiceWorld) -> uuid.UUID:
    """Steps one and two of the bypass, which lower nothing: create a low
    service, link ``p_grand`` (exposed through ``payments``) to it."""
    low = await _low_service(client, x)
    linked = await _link(client, x.w.child_admin, low, x.w.p_grand.id)
    assert linked.status_code == 201, linked.text
    return low


# ---------------------------------------------------------------------------
# The bypass
# ---------------------------------------------------------------------------


async def test_off_the_bypass_sequence_applies_as_before(client: AsyncClient) -> None:
    x = await seed_service_world(client, "off")
    low = await _bypass_until_the_unlink(client, x)
    unlinked = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    assert unlinked.status_code == 204, unlinked.text
    assert await _linked(client, x.w.p_grand.id) == {low}
    assert [r for r in await _requests(client) if r.target_id in (x.service_id, low)] == []


@pytest.mark.parametrize("mode", ["loosening_only", "all"])
async def test_the_unlink_that_lowers_the_tier_opens_a_request(
    client: AsyncClient, mode: str
) -> None:
    x = await seed_service_world(client, mode)
    low = await _bypass_until_the_unlink(client, x)
    response = await _unlink(
        client, x.w.child_admin, x.service_id, x.w.p_grand.id, justification="moved to sandbox"
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["outcome"] == "requested"
    assert body["classification"] == "loosening"
    assert body["affected_project_count"] == 1
    assert body["loosened_project_count"] == 1
    assert body["loosened"] == [
        {
            "group_id": str(x.w.grand.id),
            "project_id": str(x.w.p_grand.id),
            "field": "service_contexts",
            "before": ["internal/non_production", "internet/production"],
            "after": ["internal/non_production"],
            "hidden": False,
        }
    ]
    # Nothing changed.
    assert await _linked(client, x.w.p_grand.id) == {x.service_id, low}
    [request] = [r for r in await _requests(client) if r.target_id == x.service_id]
    assert request.state == "pending"
    assert request.group_id == x.w.child.id
    assert request.target_key == str(x.w.p_grand.id)
    assert request.justification == "moved to sandbox"
    assert request.payload["action"] == "unlink"
    assert request.payload["previous"] == ["internal/non_production", "internet/production"]
    assert request.payload["next"] == ["internal/non_production"]
    assert str(body["change_request_id"]) == str(request.id)


async def test_linking_a_project_without_a_service_to_a_low_one_opens_a_request(
    client: AsyncClient,
) -> None:
    """With no service a project is read at its stored tier, computed as if
    exposed: a low service would lower it."""
    x = await seed_service_world(client)
    low = await _low_service(client, x)
    project_id = await _new_project(client, x)
    response = await _link(client, x.w.child_admin, low, project_id, justification="sandbox only")
    assert response.status_code == 202, response.text
    assert response.json()["loosened"][0]["before"] == []
    assert await _linked(client, project_id) == set()
    [request] = [r for r in await _requests(client) if r.target_key == str(project_id)]
    assert (request.payload["action"], request.justification) == ("link", "sandbox only")


@pytest.mark.parametrize("mode", ["loosening_only", "all"])
async def test_links_and_unlinks_that_lower_nothing_apply_directly(
    client: AsyncClient, mode: str
) -> None:
    x = await seed_service_world(client, mode)
    project_id = await _new_project(client, x)
    # No service to an exposed one: the same tier.
    assert (await _link(client, x.w.child_admin, x.service_id, project_id)).status_code == 201
    low = await _low_service(client, x)
    # A low one besides the exposed one: the exposed one still decides.
    assert (await _link(client, x.w.child_admin, low, project_id)).status_code == 201
    # Unlinking the low one leaves the exposed one.
    assert (await _unlink(client, x.w.child_admin, low, project_id)).status_code == 204
    # Unlinking the last service: back to the stored tier, never lower.
    assert (await _unlink(client, x.w.child_admin, x.service_id, project_id)).status_code == 204
    assert await _linked(client, project_id) == set()
    assert [r for r in await _requests(client) if r.target_key == str(project_id)] == []


async def test_creating_a_low_service_stays_direct(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    await _low_service(client, x)


# ---------------------------------------------------------------------------
# Deciding
# ---------------------------------------------------------------------------


async def _requested_unlink(client: AsyncClient, x: ServiceWorld) -> tuple[uuid.UUID, str]:
    low = await _bypass_until_the_unlink(client, x)
    response = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    assert response.status_code == 202, response.text
    return low, str(response.json()["change_request_id"])


async def test_another_team_admin_approves_and_the_unlink_applies(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    low, request_id = await _requested_unlink(client, x)
    response = await decide(client, x.w.child_admin2, request_id)
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "applied"
    assert await _linked(client, x.w.p_grand.id) == {low}


async def test_an_applied_unlink_asks_for_a_priority_recompute_under_model_p2(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit 3-14: a deployment raise must not outlive the link it came with."""
    from services import finding_priority_store as store

    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(store, "request_recompute", lambda **kw: sent.append(kw))
    response = await decide(client, x.w.child_admin2, request_id)
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "applied"
    assert {"project_ids": [x.w.p_grand.id], "check_types": None, "cause": "service_link"} in sent


async def test_an_approved_link_applies(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    low = await _low_service(client, x)
    project_id = await _new_project(client, x)
    request_id = (await _link(client, x.w.child_admin, low, project_id)).json()["change_request_id"]
    response = await decide(client, x.w.root_admin, request_id)
    assert response.status_code == 200, response.text
    assert await _linked(client, project_id) == {low}


async def test_the_requester_does_not_approve(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    response = await decide(client, x.w.child_admin, request_id)
    _problem(response, 403, "self_decision")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_a_direct_write_in_between_is_a_revision_conflict(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    raised = await patch(client, x.w.child_admin, x.service_id, environment="unknown")
    assert raised.status_code == 200, raised.text
    _problem(await decide(client, x.w.child_admin2, request_id), 409, "revision_conflict")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_a_project_whose_services_changed_is_not_applied(client: AsyncClient) -> None:
    """Written past the API so the revision stays: the project no longer has
    the services the decider judged from."""
    x = await seed_service_world(client)
    low, request_id = await _requested_unlink(client, x)
    async with factory_of(client)() as session:
        await session.execute(update(Service).where(Service.id == low).values(exposure="internet"))
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_a_requester_demoted_before_the_decision_leaves_it_pending(
    client: AsyncClient,
) -> None:
    from models import Membership

    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    async with factory_of(client)() as session:
        await session.execute(
            update(Membership)
            .where(Membership.user_id == x.w.child_admin.id, Membership.team_id == x.w.child.id)
            .values(role="developer")
        )
        await session.commit()
    _problem(await decide(client, x.w.child_admin2, request_id), 409, "requester_not_authorized")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_lifecycle_request_withdraw_request_again_approve(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    low, first = await _requested_unlink(client, x)
    again = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    _problem(again, 409, "already_open")
    assert (await withdraw(client, x.w.child_admin, first)).status_code == 200
    second = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    assert second.status_code == 202, second.text
    response = await decide(client, x.w.child_admin2, second.json()["change_request_id"])
    assert response.status_code == 200, response.text
    assert await _linked(client, x.w.p_grand.id) == {low}


async def test_with_change_requests_off_the_lowering_unlink_is_refused(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    x = await seed_service_world(client)
    await _bypass_until_the_unlink(client, x)
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    response = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    _problem(response, 409, "change_requests_disabled")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_permission_before_state(client: AsyncClient) -> None:
    """404 for who cannot see the service, 403 for who cannot change it,
    then the state (requests switched off) for the Team Admin."""
    x = await seed_service_world(client)
    await _bypass_until_the_unlink(client, x)
    url = f"/v1/services/{x.service_id}/projects/{x.w.p_grand.id}"
    assert (await client.delete(url, headers=bearer(x.w.outsider))).status_code == 404
    assert (await client.delete(url, headers=bearer(x.w.sibling_admin))).status_code == 404
    assert (await client.delete(url, headers=bearer(x.w.viewer))).status_code == 403
    assert (await client.delete(url, headers=bearer(x.w.developer))).status_code == 403
    assert x.service_id in await _linked(client, x.w.p_grand.id)
    await set_approval(client, x, "off")
    assert (await client.delete(url, headers=bearer(x.w.child_admin))).status_code == 204


@pytest.mark.parametrize(
    "payload",
    [
        {"service_id": "other"},
        {"action": "relink"},
        {"project_id": str(uuid.uuid4())},
        {"previous": "internet/production"},
    ],
    ids=["other_service", "unknown_action", "other_project", "previous_not_a_list"],
)
async def test_a_request_that_does_not_say_what_to_change_is_not_applied(
    client: AsyncClient, payload: dict[str, Any]
) -> None:
    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    async with factory_of(client)() as session:
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        row.payload = {**row.payload, **payload}
        await session.commit()
    _problem(await decide(client, x.w.child_admin2, request_id), 409, "apply_unavailable")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_a_link_to_a_project_archived_since_is_not_applied(client: AsyncClient) -> None:
    """The applier checks the link itself again: the project's services are
    the same, but it was archived after the request."""
    from datetime import UTC, datetime

    from models import Project

    x = await seed_service_world(client)
    low = await _low_service(client, x)
    project_id = await _new_project(client, x)
    request_id = (await _link(client, x.w.child_admin, low, project_id)).json()["change_request_id"]
    async with factory_of(client)() as session:
        await session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(UTC))
        )
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert "archived" in response.json()["detail"]
    assert await _linked(client, project_id) == set()


async def test_an_approval_with_services_off_stays_pending(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def test_the_applier_compares_the_revision_itself(client: AsyncClient) -> None:
    from services import change_request_service as crs
    from services.service_link_changes import apply_service_link_request
    from tests._change_requests import bump_revision
    from tests._check_policies import principal

    x = await seed_service_world(client)
    _low, request_id = await _requested_unlink(client, x)
    async with factory_of(client)() as session:
        await bump_revision(session, x.w.org.id)
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        with pytest.raises(crs.ChangeRequestRevisionConflict):
            await apply_service_link_request(
                session, await principal(session, x.w.child_admin2), row
            )
        await session.rollback()
    assert x.service_id in await _linked(client, x.w.p_grand.id)


async def _second_exposed_service(client: AsyncClient, x: ServiceWorld) -> uuid.UUID:
    created = await client.post(
        "/v1/services",
        json={
            "owner_group_id": str(x.w.child.id),
            "name": "storefront",
            "exposure": "internet",
            "environment": "production",
        },
        headers=bearer(x.w.child_admin),
    )
    assert created.status_code == 201, created.text
    return uuid.UUID(created.json()["id"])


async def test_a_request_pointed_at_another_project_is_not_applied(client: AsyncClient) -> None:
    """The payload's project must be the one the request is keyed on, even
    when the other project has the same services and so the same contexts."""
    x = await seed_service_world(client, "off")
    low = await _bypass_until_the_unlink(client, x)
    other = await _new_project(client, x)
    for service_id in (x.service_id, low):
        assert (await _link(client, x.w.child_admin, service_id, other)).status_code == 201
    await set_approval(client, x, "loosening_only")
    response = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    assert response.status_code == 202, response.text
    request_id = response.json()["change_request_id"]
    async with factory_of(client)() as session:
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        row.payload = {**row.payload, "project_id": str(other)}
        await session.commit()
    _problem(await decide(client, x.w.child_admin2, request_id), 409, "apply_unavailable")
    assert await _linked(client, other) == {x.service_id, low}


async def test_an_unlink_whose_link_is_gone_is_not_applied(client: AsyncClient) -> None:
    """The link was replaced, past the API, by one to another exposed
    service: the project's contexts are what the request recorded, but there
    is no link left to remove."""
    from sqlalchemy import delete

    x = await seed_service_world(client)
    low, request_id = await _requested_unlink(client, x)
    exposed = await _second_exposed_service(client, x)
    async with factory_of(client)() as session:
        await session.execute(
            delete(ServiceProject).where(
                ServiceProject.service_id == x.service_id,
                ServiceProject.project_id == x.w.p_grand.id,
            )
        )
        session.add(ServiceProject(service_id=exposed, project_id=x.w.p_grand.id))
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert "no longer linked" in response.json()["detail"]
    assert await _linked(client, x.w.p_grand.id) == {low, exposed}


# ---------------------------------------------------------------------------
# Group moves (PR #858 security review, round 2)
# ---------------------------------------------------------------------------

GROUP_MOVE_TYPE = "https://docs.trustedoss.io/errors/group-move-lowers-service-tier"


async def _move(client: AsyncClient, x: ServiceWorld, group: Any, parent: Any) -> Response:
    return await client.post(
        f"/v1/admin/teams/{group.id}/reparent",
        json={"new_parent_id": str(parent.id) if parent is not None else None},
        headers=bearer(x.w.super_admin),
    )


async def _move_preview(client: AsyncClient, x: ServiceWorld, group: Any, parent: Any) -> Any:
    response = await client.get(
        f"/v1/admin/teams/{group.id}/reparent-preview",
        params={"new_parent_id": str(parent.id)},
        headers=bearer(x.w.super_admin),
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _parent_of(client: AsyncClient, group_id: uuid.UUID) -> uuid.UUID | None:
    async with factory_of(client)() as session:
        parent: uuid.UUID | None = (
            await session.execute(select(Team.parent_group_id).where(Team.id == group_id))
        ).scalar_one()
        return parent


async def _grand_service(client: AsyncClient, x: ServiceWorld, user: Any) -> uuid.UUID:
    """A service of ``grand``, internal and non-production, made directly."""
    created = await client.post(
        "/v1/services",
        json={
            "owner_group_id": str(x.w.grand.id),
            "name": "grand-sandbox",
            "exposure": "internal",
            "environment": "non_production",
        },
        headers=bearer(user),
    )
    assert created.status_code == 201, created.text
    return uuid.UUID(created.json()["id"])


async def _with_grand_sandbox(client: AsyncClient, x: ServiceWorld) -> uuid.UUID:
    """``p_grand`` also linked to the low ``grand-sandbox``, which raises
    nothing. Without it, dropping ``payments`` leaves the stored tier
    (``unknown``), which ranks with ``internet`` and lowers nothing."""
    sandbox = await _grand_service(client, x, x.w.child_admin)
    assert (await _link(client, x.w.child_admin, sandbox, x.w.p_grand.id)).status_code == 201
    return sandbox


@pytest.mark.parametrize("mode", ["loosening_only", "all"])
async def test_a_group_move_that_lowers_a_tier_is_refused_while_approval_is_asked(
    client: AsyncClient, mode: str
) -> None:
    """``grand`` moving under ``sibling`` leaves ``p_grand``'s link to
    ``payments`` (owned by ``child``) outside its owner tree, so reads drop
    it and the project keeps only the low ``grand-sandbox``: refused, with
    the preview saying so first. ``grand-sandbox`` stays counted and is not
    named."""
    x = await seed_service_world(client, mode)
    await _with_grand_sandbox(client, x)
    preview = await _move_preview(client, x, x.w.grand, x.w.sibling)
    assert preview["service_tier_lowered_project_count"] == 1
    assert preview["service_tier_lowered_services"] == ["payments"]
    assert preview["refused"] is True
    moved = await _move(client, x, x.w.grand, x.w.sibling)
    assert moved.status_code == 409, moved.text
    body = moved.json()
    assert body["type"] == GROUP_MOVE_TYPE
    assert body["reason"] == "service_tier_lowered"
    assert body["lowered_services"] == ["payments"]
    assert body["lowered_project_count"] == 1
    assert await _parent_of(client, x.w.grand.id) == x.w.child.id


async def _archive(client: AsyncClient, x: ServiceWorld) -> None:
    response = await client.delete(
        f"/v1/projects/{x.w.p_grand.id}", headers=bearer(x.w.child_admin)
    )
    assert response.status_code == 204, response.text


async def test_a_group_move_counts_an_archived_project_and_its_unlink_clears_it(
    client: AsyncClient,
) -> None:
    """Archiving ``p_grand`` first does not get the move past the refusal, and
    the way out the refusal names works for an archived project: its unlink
    goes through a request."""
    x = await seed_service_world(client, "loosening_only")
    await _with_grand_sandbox(client, x)
    await _archive(client, x)
    preview = await _move_preview(client, x, x.w.grand, x.w.sibling)
    assert preview["service_tier_lowered_project_count"] == 1
    assert preview["refused"] is True
    moved = await _move(client, x, x.w.grand, x.w.sibling)
    assert moved.status_code == 409, moved.text
    assert moved.json()["lowered_project_count"] == 1
    assert moved.json()["lowered_projects"] == [
        {"project_id": str(x.w.p_grand.id), "archived": True}
    ]
    assert await _parent_of(client, x.w.grand.id) == x.w.child.id

    asked = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    assert asked.status_code == 202, asked.text
    approved = await decide(client, x.w.child_admin2, asked.json()["change_request_id"])
    assert approved.status_code == 200, approved.text
    again = await _move(client, x, x.w.grand, x.w.sibling)
    assert again.status_code == 200, again.text
    assert await _parent_of(client, x.w.grand.id) == x.w.sibling.id


async def test_off_a_group_move_that_lowers_a_tier_applies(client: AsyncClient) -> None:
    x = await seed_service_world(client, "off")
    await _with_grand_sandbox(client, x)
    preview = await _move_preview(client, x, x.w.grand, x.w.sibling)
    # Under off the preview answers as before D3-9: no tier fields.
    assert set(preview) == PREVIEW_KEYS_BEFORE
    moved = await _move(client, x, x.w.grand, x.w.sibling)
    assert moved.status_code == 200, moved.text
    assert await _parent_of(client, x.w.grand.id) == x.w.sibling.id


async def test_a_group_move_that_lowers_nothing_applies_while_approval_is_asked(
    client: AsyncClient,
) -> None:
    """``grand`` moving under ``empty`` stays in ``child``'s tree: the link
    still counts, nothing is lowered."""
    x = await seed_service_world(client, "all")
    await _with_grand_sandbox(client, x)
    preview = await _move_preview(client, x, x.w.grand, x.w.empty)
    assert preview["service_tier_lowered_project_count"] == 0
    assert preview["service_tier_lowered_services"] == []
    assert preview["refused"] is False
    moved = await _move(client, x, x.w.grand, x.w.empty)
    assert moved.status_code == 200, moved.text
    assert await _parent_of(client, x.w.grand.id) == x.w.empty.id


async def test_a_group_move_after_the_unlink_request_is_approved_applies(
    client: AsyncClient,
) -> None:
    """The way the refusal names: unlink through a request, then move."""
    x = await seed_service_world(client)
    await _with_grand_sandbox(client, x)
    unlinked = await _unlink(client, x.w.child_admin, x.service_id, x.w.p_grand.id)
    assert unlinked.status_code == 202, unlinked.text
    approved = await decide(client, x.w.child_admin2, unlinked.json()["change_request_id"])
    assert approved.status_code == 200, approved.text
    moved = await _move(client, x, x.w.grand, x.w.sibling)
    assert moved.status_code == 200, moved.text


# ---------------------------------------------------------------------------
# GROUP_CASCADE_ENABLED off (round 2)
# ---------------------------------------------------------------------------


async def test_with_the_cascade_off_the_gate_counts_links_as_reads_do(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the cascade off, ``p_grand``'s link to ``payments`` (owned by
    ``child``) is stale for every read, so the project shows no service.
    Linking it to a low service of ``grand`` lowers its tier from the
    stored one: a request, not a link. Counting the stale link would have
    seen ``internet/production`` and linked directly."""
    x = await seed_service_world(client)
    async with factory_of(client)() as session:
        grand_admin = await make_user(session)
        await make_membership(session, user=grand_admin, team=x.w.grand, role="group_admin")
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    sandbox = await _grand_service(client, x, grand_admin)
    linked = await _link(client, grand_admin, sandbox, x.w.p_grand.id)
    assert linked.status_code == 202, linked.text
    [request] = [r for r in await _requests(client) if r.target_id == sandbox]
    assert request.payload["previous"] == []
    assert request.payload["next"] == ["internal/non_production"]
    assert sandbox not in await _linked(client, x.w.p_grand.id)


# ---------------------------------------------------------------------------
# PR #858 final review
# ---------------------------------------------------------------------------

#: The move preview's fields before D3-9 (main), all ``off`` answers.
PREVIEW_KEYS_BEFORE = {"affected_project_count", "loosened_project_count", "loosened_project_ids"}
OWNER_MOVE_TYPE = "https://docs.trustedoss.io/errors/service-owner-move-lowers-service-tier"


async def test_off_the_move_preview_answers_as_before(client: AsyncClient) -> None:
    x = await seed_service_world(client, "off")
    await _with_grand_sandbox(client, x)
    preview = await _move_preview(client, x, x.w.grand, x.w.sibling)
    assert set(preview) == PREVIEW_KEYS_BEFORE
    await set_approval(client, x, "loosening_only")
    gated = await _move_preview(client, x, x.w.grand, x.w.sibling)
    assert set(gated) == PREVIEW_KEYS_BEFORE | {
        "service_tier_lowered_project_count",
        "service_tier_lowered_services",
        "refused",
    }


async def _until_a_waiter(client: AsyncClient) -> None:
    for _ in range(200):
        async with factory_of(client)() as session:
            waiting = (
                await session.execute(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                    )
                )
            ).scalar_one()
        if waiting >= 1:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("nothing ever waited")


@pytest.mark.parametrize("action", ["link", "unlink"])
async def test_approval_switched_on_while_a_link_waits_is_honoured(
    client: AsyncClient, action: str
) -> None:
    """Another session holds the organization and the service and switches
    approval on. The link or unlink, sent while the setting still read
    ``off``, waits for the organization, reads the setting under its lock
    and opens a request. Read before the lock, it saw ``off`` and applied."""
    x = await seed_service_world(client, "off")
    if action == "link":
        target = await _low_service(client, x)
        project_id = await _new_project(client, x)
    else:
        await _with_grand_sandbox(client, x)
        target, project_id = x.service_id, x.w.p_grand.id
    before = await _linked(client, project_id)
    async with factory_of(client)() as holder:
        await holder.execute(
            text("SELECT id FROM organizations WHERE id = :org FOR UPDATE"), {"org": x.w.org.id}
        )
        await holder.execute(select(Service.id).where(Service.id == target).with_for_update())
        await holder.execute(
            text(
                "UPDATE organizations SET policy_change_approval = 'loosening_only' WHERE id = :org"
            ),
            {"org": x.w.org.id},
        )
        call = _link if action == "link" else _unlink
        task = asyncio.create_task(call(client, x.w.child_admin, target, project_id))
        await _until_a_waiter(client)
        await holder.commit()
        response = await task
    assert response.status_code == 202, response.text
    assert await _linked(client, project_id) == before


async def _owner_world(client: AsyncClient, mode: str) -> tuple[ServiceWorld, uuid.UUID, Any]:
    """``edge`` (internet, production) and ``grand-sandbox`` (internal,
    non-production), both owned by ``grand`` and linked to ``p_grand``, and a
    user who is Team Admin of ``grand`` and of ``child`` directly, so the
    move works with the cascade off too."""
    x = await seed_service_world(client, mode)
    await _with_grand_sandbox(client, x)
    created = await client.post(
        "/v1/services",
        json={
            "owner_group_id": str(x.w.grand.id),
            "name": "edge",
            "exposure": "internet",
            "environment": "production",
        },
        headers=bearer(x.w.child_admin),
    )
    assert created.status_code == 201, created.text
    edge = uuid.UUID(created.json()["id"])
    assert (await _link(client, x.w.child_admin, edge, x.w.p_grand.id)).status_code == 201
    async with factory_of(client)() as session:
        admin = await make_user(session)
        await make_membership(session, user=admin, team=x.w.grand, role="group_admin")
        await make_membership(session, user=admin, team=x.w.child, role="group_admin")
    return x, edge, admin


async def _owner_of(client: AsyncClient, service_id: uuid.UUID) -> uuid.UUID:
    async with factory_of(client)() as session:
        owner: uuid.UUID = (
            await session.execute(select(Service.owner_group_id).where(Service.id == service_id))
        ).scalar_one()
        return owner


@pytest.mark.parametrize("mode", ["loosening_only", "all"])
async def test_an_owner_move_that_lowers_a_tier_is_refused_while_approval_is_asked(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """With the cascade off, moving ``edge`` from ``grand`` to its parent
    ``child`` is allowed by the tree, but reads stop counting its link to
    ``p_grand``, which keeps only ``grand-sandbox``: refused."""
    x, edge, admin = await _owner_world(client, mode)
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    moved = await patch(client, admin, edge, owner_group_id=str(x.w.child.id))
    assert moved.status_code == 409, moved.text
    body = moved.json()
    assert body["type"] == OWNER_MOVE_TYPE
    assert body["reason"] == "service_tier_lowered"
    assert body["lowered_services"] == ["edge"]
    assert body["lowered_project_count"] == 1
    assert await _owner_of(client, edge) == x.w.grand.id


async def test_an_owner_move_counts_an_archived_project(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    x, edge, admin = await _owner_world(client, "loosening_only")
    await _archive(client, x)
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    moved = await patch(client, admin, edge, owner_group_id=str(x.w.child.id))
    assert moved.status_code == 409, moved.text
    assert moved.json()["lowered_project_count"] == 1
    assert moved.json()["lowered_projects"] == [
        {"project_id": str(x.w.p_grand.id), "archived": True}
    ]
    assert await _owner_of(client, edge) == x.w.grand.id


@pytest.mark.parametrize("archived", [False, True])
async def test_an_owner_move_names_only_the_projects_the_caller_may_read(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, archived: bool
) -> None:
    """``edge`` moves from ``child`` to its parent by an administrator of
    those two groups only. With the cascade off they cannot read ``p_grand``,
    so the refusal counts it and says nothing else about it, archived or not."""
    x, edge, _admin = await _owner_world(client, "loosening_only")
    if archived:
        await _archive(client, x)
    lowering = ReparentLowering(
        projects=(LoweredProject(x.w.p_grand.id, archived),), service_names=("edge",)
    )

    async def lowered(*_args: Any, **_kwargs: Any) -> ReparentLowering:
        return lowering

    monkeypatch.setattr(service_link_changes, "owner_move_lowering", lowered)
    async with factory_of(client)() as session:
        admin = await make_user(session)
        await make_membership(session, user=admin, team=x.w.child, role="group_admin")
        await make_membership(session, user=admin, team=x.w.root, role="group_admin")
    moved_up = await patch(client, x.w.super_admin, edge, owner_group_id=str(x.w.child.id))
    assert moved_up.status_code == 409, moved_up.text
    assert moved_up.json()["lowered_projects"] == [
        {"project_id": str(x.w.p_grand.id), "archived": archived}
    ]
    async with factory_of(client)() as session:
        await session.execute(
            update(Service).where(Service.id == edge).values(owner_group_id=x.w.child.id)
        )
        await session.commit()
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    moved = await patch(client, admin, edge, owner_group_id=str(x.w.root.id))
    assert moved.status_code == 409, moved.text
    assert moved.json()["lowered_project_count"] == 1
    assert moved.json()["lowered_projects"] == []
    assert str(x.w.p_grand.id) not in moved.text


async def test_an_owner_move_that_lowers_nothing_applies_while_approval_is_asked(
    client: AsyncClient,
) -> None:
    """With the cascade on, ``p_grand`` stays in ``child``'s tree."""
    x, edge, admin = await _owner_world(client, "all")
    moved = await patch(client, admin, edge, owner_group_id=str(x.w.child.id))
    assert moved.status_code == 200, moved.text
    assert await _owner_of(client, edge) == x.w.child.id


async def test_off_an_owner_move_that_lowers_a_tier_applies(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    x, edge, admin = await _owner_world(client, "off")
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    moved = await patch(client, admin, edge, owner_group_id=str(x.w.child.id))
    assert moved.status_code == 200, moved.text
    assert await _owner_of(client, edge) == x.w.child.id
