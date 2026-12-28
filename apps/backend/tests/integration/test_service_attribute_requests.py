# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Service exposure and environment through change requests (D3-9), on a
real database.

- ``off``: a lowering write applies, as before, and raises the revision.
- ``loosening_only``: a lowering write opens a ``service_attribute`` request
  (202, the 4-05a shape) and changes nothing; a raise, or a change between
  values of equal rank, applies directly.
- ``all``: every exposure or environment change opens one; other fields apply.
- A request that needs approval carries the attribute change alone.
- Another Team Admin's approval applies it and the service's tier is the
  lowered one on the next read; the requester does not decide; a direct
  write in between makes the approval a revision conflict.
- Lifecycle: request, withdraw, request again, approve.
- Authority is re-judged at decision: a requester or decider who lost Team
  Admin, a service moved to another group or organization.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text, update

from models import AuditLog, Membership, SecurityFinding, Team, User
from models.change_request import ChangeRequest
from models.service import Service, ServiceProject
from tests._check_policies import set_mode
from tests._db_required import migrate_to_head
from tests._existing_policy_writes import bearer, factory_of
from tests._helpers import make_project
from tests._service_attribute_writes import (
    ServiceWorld,
    decide,
    org_revision,
    patch,
    seed_service_world,
    stored,
    withdraw,
)

pytestmark = pytest.mark.integration

PROBLEM_JSON = "application/problem+json"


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


async def _requests_of(client: AsyncClient, service_id: uuid.UUID) -> list[ChangeRequest]:
    async with factory_of(client)() as session:
        rows = await session.execute(
            select(ChangeRequest)
            .where(ChangeRequest.target_id == service_id)
            .order_by(ChangeRequest.created_at)
        )
        return list(rows.scalars())


async def _service_updates(client: AsyncClient, service_id: uuid.UUID) -> list[AuditLog]:
    async with factory_of(client)() as session:
        rows = await session.execute(
            select(AuditLog)
            .where(
                AuditLog.target_table == "services",
                AuditLog.target_id == str(service_id),
                AuditLog.action == "update",
            )
            .order_by(AuditLog.created_at, AuditLog.id)
        )
        return list(rows.scalars())


def _problem(response: Any, status: int, reason: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json().get("reason") == reason, response.json()


async def _requested(client: AsyncClient, x: ServiceWorld, **body: Any) -> str:
    """Open a request through the PATCH and return its id."""
    response = await patch(client, x.w.child_admin, x.service_id, **body)
    assert response.status_code == 202, response.text
    return str(response.json()["change_request_id"])


# ---------------------------------------------------------------------------
# What a write does
# ---------------------------------------------------------------------------


async def test_off_applies_a_lowering_write_and_raises_the_revision(client: AsyncClient) -> None:
    x = await seed_service_world(client, mode="off")
    revision = await org_revision(client, x)
    response = await patch(client, x.w.child_admin, x.service_id, exposure="internal")
    assert response.status_code == 200, response.text
    assert (await stored(client, x.service_id)).exposure == "internal"
    assert await org_revision(client, x) == revision + 1
    assert await _requests_of(client, x.service_id) == []


async def test_off_a_write_of_other_fields_leaves_the_revision(client: AsyncClient) -> None:
    x = await seed_service_world(client, mode="off")
    revision = await org_revision(client, x)
    response = await patch(client, x.w.child_admin, x.service_id, name="renamed")
    assert response.status_code == 200, response.text
    same = await patch(client, x.w.child_admin, x.service_id, exposure="internet")
    assert same.status_code == 200, same.text
    assert await org_revision(client, x) == revision


async def test_loosening_only_a_lowering_write_opens_a_request_and_changes_nothing(
    client: AsyncClient,
) -> None:
    x = await seed_service_world(client)
    revision = await org_revision(client, x)
    updates = len(await _service_updates(client, x.service_id))
    response = await patch(
        client,
        x.w.child_admin,
        x.service_id,
        exposure="internal",
        environment="non_production",
        justification="moved behind the gateway",
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["outcome"] == "requested"
    assert body["classification"] == "loosening"
    assert body["policy_revision"] == revision
    assert body["loosened"] == [
        {
            "group_id": str(x.w.child.id),
            "field": "exposure",
            "before": "internet",
            "after": "internal",
            "hidden": False,
        },
        {
            "group_id": str(x.w.child.id),
            "field": "environment",
            "before": "production",
            "after": "non_production",
            "hidden": False,
        },
    ]
    assert body["loosened_count"] == 2
    assert body["affected_project_count"] == 1
    assert body["loosened_project_count"] == 1
    service = await stored(client, x.service_id)
    assert (service.exposure, service.environment) == ("internet", "production")
    assert await org_revision(client, x) == revision
    assert len(await _service_updates(client, x.service_id)) == updates
    [request] = await _requests_of(client, x.service_id)
    assert str(request.id) == body["change_request_id"]
    assert request.target_kind == "service_attribute"
    assert request.target_key == ""
    assert request.group_id == x.w.child.id
    assert request.organization_id == x.w.org.id
    assert request.base_revision == revision
    assert request.classification == "loosening"
    assert request.justification == "moved behind the gateway"
    assert request.requested_by_user_id == x.w.child_admin.id
    assert request.payload["service_id"] == str(x.service_id)
    assert request.payload["changes"] == {"exposure": "internal", "environment": "non_production"}
    assert request.payload["previous"] == {"exposure": "internet", "environment": "production"}


@pytest.mark.parametrize(
    ("start", "change"),
    [
        ({"exposure": "internal"}, {"exposure": "internet"}),
        ({"environment": "non_production"}, {"environment": "production"}),
        ({}, {"exposure": "unknown"}),
        ({}, {"environment": "unknown"}),
    ],
    ids=["raise_exposure", "raise_environment", "equal_exposure", "equal_environment"],
)
async def test_loosening_only_a_raise_or_an_equal_rank_applies_directly(
    client: AsyncClient, start: dict[str, str], change: dict[str, str]
) -> None:
    x = await seed_service_world(client, **start)
    revision = await org_revision(client, x)
    response = await patch(client, x.w.child_admin, x.service_id, **change)
    assert response.status_code == 200, response.text
    [(field, value)] = change.items()
    assert response.json()[field] == value
    assert getattr(await stored(client, x.service_id), field) == value
    assert await org_revision(client, x) == revision + 1
    assert await _requests_of(client, x.service_id) == []


async def test_loosening_only_a_lowering_write_with_other_fields_is_refused(
    client: AsyncClient,
) -> None:
    x = await seed_service_world(client)
    revision = await org_revision(client, x)
    for extra in ({"name": "renamed"}, {"data_classification": "restricted"}, {"owner_team": "t"}):
        response = await patch(client, x.w.child_admin, x.service_id, exposure="internal", **extra)
        _problem(response, 422, "attribute_change_alone")
    moved = await patch(
        client, x.w.child_admin, x.service_id, exposure="internal", owner_group_id=str(x.w.grand.id)
    )
    _problem(moved, 422, "attribute_change_alone")
    service = await stored(client, x.service_id)
    assert (service.exposure, service.name, service.owner_group_id) == (
        "internet",
        "payments",
        x.w.child.id,
    )
    assert await org_revision(client, x) == revision
    assert await _requests_of(client, x.service_id) == []
    # Fields sent with their current values are not other changes.
    same = await patch(client, x.w.child_admin, x.service_id, exposure="internal", name="payments")
    assert same.status_code == 202, same.text


async def test_all_every_attribute_change_opens_a_request_and_other_fields_apply(
    client: AsyncClient,
) -> None:
    x = await seed_service_world(client, mode="all", exposure="internal")
    raised = await patch(client, x.w.child_admin, x.service_id, exposure="internet")
    assert raised.status_code == 202, raised.text
    assert raised.json()["classification"] == "other"
    assert raised.json()["loosened"] == []
    assert (await stored(client, x.service_id)).exposure == "internal"
    [request] = await _requests_of(client, x.service_id)
    assert request.classification == "other"
    renamed = await patch(client, x.w.child_admin, x.service_id, name="renamed")
    assert renamed.status_code == 200, renamed.text
    assert (await stored(client, x.service_id)).name == "renamed"


async def test_with_change_requests_off_a_lowering_write_is_refused(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    x = await seed_service_world(client)
    revision = await org_revision(client, x)
    response = await patch(client, x.w.child_admin, x.service_id, exposure="internal")
    _problem(response, 409, "change_requests_disabled")
    assert (await stored(client, x.service_id)).exposure == "internet"
    assert await org_revision(client, x) == revision


async def test_a_second_request_on_the_same_service_is_409(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    await _requested(client, x, exposure="internal")
    response = await patch(client, x.w.child_admin2, x.service_id, environment="non_production")
    _problem(response, 409, "already_open")


async def test_order_404_then_403_before_the_request(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    sid = x.service_id
    hidden = await patch(client, x.w.outsider, sid, exposure="internal")
    assert hidden.status_code == 404
    for user in (x.w.viewer, x.w.developer, x.root_admin_child_viewer):
        response = await patch(client, user, sid, exposure="internal")
        assert response.status_code == 403, response.text
    assert await _requests_of(client, sid) == []


# ---------------------------------------------------------------------------
# Deciding
# ---------------------------------------------------------------------------


async def _finding_with_stored_priority(client: AsyncClient, x: ServiceWorld) -> None:
    from services.finding_priority import PriorityInputs, compute_priority
    from services.finding_priority_store import encode_priority_key

    result = compute_priority(PriorityInputs(check_type="sast", severity="medium"))
    now = datetime.now(tz=UTC)
    async with factory_of(client)() as session:
        session.add(
            SecurityFinding(
                project_id=x.w.p_grand.id,
                check_type="sast",
                fingerprint=uuid.uuid4().hex * 2,
                fingerprint_version=1,
                tool_family="semgrep",
                rule_id="rule",
                fingerprint_basis="tool",
                severity="medium",
                first_seen_at=now,
                last_seen_at=now,
                status="new",
                priority_tier=result.tier,
                priority_key=encode_priority_key(result),
                priority_reasons=list(result.reasons),
                priority_model=result.model,
                priority_computed_at=now,
            )
        )
        await session.commit()


async def _service_tier(client: AsyncClient, x: ServiceWorld) -> str:
    """The finding's tier for the service, as the findings list reads it."""
    from services import security_finding_read_service as reads
    from tests._check_policies import principal

    async with factory_of(client)() as session:
        actor = await principal(session, x.w.child_admin2)
        page = await reads.list_findings(
            session, actor, x.w.p_grand.id, filters=reads.FindingFilters(), sort="priority"
        )
    [item] = page.items
    [service] = item.service_priorities or []
    assert service.service_id == x.service_id
    return str(service.priority_tier)


async def test_another_team_admin_approves_and_the_tier_is_lowered(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    # Exposure and environment are one raise group of model p1: lowering the
    # exposure moves the tier when the environment no longer raises it.
    x = await seed_service_world(client, environment="non_production")
    await _finding_with_stored_priority(client, x)
    assert await _service_tier(client, x) == "medium"
    request_id = await _requested(client, x, exposure="internal")
    assert await _service_tier(client, x) == "medium"
    revision = await org_revision(client, x)
    response = await decide(client, x.w.child_admin2, request_id)
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "applied"
    assert (await stored(client, x.service_id)).exposure == "internal"
    assert await org_revision(client, x) == revision + 1
    assert await _service_tier(client, x) == "low"
    # Audited like a direct write: bound to the owner group, the lowering
    # flagged, so the history shows it.
    last = (await _service_updates(client, x.service_id))[-1]
    assert last.group_id == x.w.child.id
    assert last.actor_user_id == x.w.child_admin2.id
    diff = last.diff or {}
    assert diff["exposure"] == "internal"
    assert diff["exposure_lowered"] is True
    history = await client.get(
        f"/v1/services/{x.service_id}/history", headers=bearer(x.w.child_admin)
    )
    assert history.json()["items"][0]["exposure_lowered"] is True


async def test_a_parent_admin_and_a_super_admin_approve(client: AsyncClient) -> None:
    for decider in ("root_admin", "super_admin"):
        x = await seed_service_world(client)
        request_id = await _requested(client, x, environment="non_production")
        response = await decide(client, getattr(x.w, decider), request_id)
        assert response.status_code == 200, (decider, response.text)
        assert (await stored(client, x.service_id)).environment == "non_production"


async def test_the_requester_does_not_approve(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    response = await decide(client, x.w.child_admin, request_id)
    _problem(response, 403, "self_decision")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_a_direct_write_in_between_makes_the_approval_a_revision_conflict(
    client: AsyncClient,
) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    # An equal-rank change applies directly and moves the revision.
    direct = await patch(client, x.w.child_admin2, x.service_id, environment="unknown")
    assert direct.status_code == 200, direct.text
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "revision_conflict")
    assert (await stored(client, x.service_id)).exposure == "internet"
    [request] = await _requests_of(client, x.service_id)
    assert request.state == "pending"


async def test_lifecycle_request_withdraw_request_again_approve(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    first = await _requested(client, x, exposure="internal")
    withdrawn = await withdraw(client, x.w.child_admin, first)
    assert withdrawn.status_code == 200, withdrawn.text
    assert withdrawn.json()["state"] == "cancelled"
    assert (await stored(client, x.service_id)).exposure == "internet"
    second = await _requested(client, x, exposure="internal")
    assert second != first
    approved = await decide(client, x.w.child_admin2, second)
    assert approved.status_code == 200, approved.text
    assert (await stored(client, x.service_id)).exposure == "internal"
    states = [r.state for r in await _requests_of(client, x.service_id)]
    assert states == ["cancelled", "applied"]
    # The withdrawn one stays closed.
    _problem(await decide(client, x.w.child_admin2, first), 409, "already_closed")


async def _demote(
    client: AsyncClient, user_id: uuid.UUID, group_id: uuid.UUID, role: str = "viewer"
) -> None:
    async with factory_of(client)() as session:
        await session.execute(
            update(Membership)
            .where(Membership.user_id == user_id, Membership.team_id == group_id)
            .values(role=role)
        )
        await session.commit()


async def test_a_requester_demoted_before_the_decision_leaves_it_pending(
    client: AsyncClient,
) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    await _demote(client, x.w.child_admin.id, x.w.child.id)
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "requester_not_authorized")
    assert (await stored(client, x.service_id)).exposure == "internet"
    [request] = await _requests_of(client, x.service_id)
    assert request.state == "pending"


async def test_a_decider_demoted_before_the_decision_is_refused(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    # A developer passes the route's floor and meets the decider check.
    await _demote(client, x.w.child_admin2.id, x.w.child.id, role="developer")
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 403, "not_group_admin")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_the_request_follows_an_owner_move(client: AsyncClient) -> None:
    """Moved up to ``root``: the child's other admin no longer sees it (404),
    root's admin does, and the requester, who administers ``child`` only, no
    longer may make the change (409, pending)."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    moved = await patch(client, x.w.root_admin, x.service_id, owner_group_id=str(x.w.root.id))
    assert moved.status_code == 200, moved.text
    response = await decide(client, x.w.child_admin2, request_id)
    assert response.status_code == 404, response.text
    [request] = await _requests_of(client, x.service_id)
    assert request.group_id == x.w.root.id
    response = await decide(client, x.w.root_admin, request_id)
    _problem(response, 409, "requester_not_authorized")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_a_service_moved_to_another_organization_is_not_applied(
    client: AsyncClient,
) -> None:
    """The API refuses such a move while the request waits; one that got
    there anyway (written past the API) is not applied."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        await session.execute(
            delete(ServiceProject).where(ServiceProject.service_id == x.service_id)
        )
        await session.execute(
            update(Service)
            .where(Service.id == x.service_id)
            .values(owner_group_id=x.w.other_group.id, organization_id=x.w.other_org.id)
        )
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    service = await stored(client, x.service_id)
    assert (service.exposure, service.organization_id) == ("internet", x.w.other_org.id)
    [request] = await _requests_of(client, x.service_id)
    assert request.group_id == x.w.child.id
    assert request.state == "pending"


async def test_an_approval_with_services_off_stays_pending(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_a_deleted_service_is_not_applied(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        await session.execute(delete(Service).where(Service.id == x.service_id))
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")


# ---------------------------------------------------------------------------
# Under the organization's lock
# ---------------------------------------------------------------------------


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
    raise AssertionError("nothing ever waited for the organization row")


@pytest.mark.parametrize(("change", "status"), [("demote", 403), ("deactivate", 404)])
async def test_a_write_takes_the_organization_first_and_is_judged_again_after_the_wait(
    client: AsyncClient, change: str, status: int
) -> None:
    """The write waits on the organization row before it locks the service;
    a Team Admin demoted while it waited is refused as they are now (403),
    and one deactivated meets the service as hidden (404)."""
    from models import Organization

    x = await seed_service_world(client)
    async with factory_of(client)() as holder:
        await holder.execute(
            select(Organization.id).where(Organization.id == x.w.org.id).with_for_update()
        )
        write = asyncio.create_task(
            patch(client, x.w.child_admin, x.service_id, exposure="internal")
        )
        await _until_a_waiter(client)
        # The service row is free: the write has not taken it yet.
        async with factory_of(client)() as probe:
            await probe.execute(text("SET LOCAL lock_timeout = '1s'"))
            await probe.execute(
                select(Service.id).where(Service.id == x.service_id).with_for_update()
            )
            await probe.rollback()
        if change == "demote":
            await holder.execute(
                update(Membership)
                .where(Membership.user_id == x.w.child_admin.id, Membership.team_id == x.w.child.id)
                .values(role="developer")
            )
        else:
            await holder.execute(
                update(User).where(User.id == x.w.child_admin.id).values(is_active=False)
            )
        await holder.commit()
        response = await write
    assert response.status_code == status, response.text
    assert await _requests_of(client, x.service_id) == []


async def test_a_service_moved_to_another_organization_during_the_wait_is_503(
    client: AsyncClient,
) -> None:
    from models import Organization

    x = await seed_service_world(client)
    unlinked = await client.delete(
        f"/v1/services/{x.service_id}/projects/{x.w.p_grand.id}", headers=bearer(x.w.child_admin)
    )
    assert unlinked.status_code == 204
    async with factory_of(client)() as holder:
        await holder.execute(
            select(Organization.id).where(Organization.id == x.w.org.id).with_for_update()
        )
        write = asyncio.create_task(
            patch(client, x.w.super_admin, x.service_id, exposure="internal")
        )
        await _until_a_waiter(client)
        await holder.execute(
            update(Service)
            .where(Service.id == x.service_id)
            .values(owner_group_id=x.w.other_group.id, organization_id=x.w.other_org.id)
        )
        await holder.commit()
        response = await write
    _problem(response, 503, "busy")
    assert (await stored(client, x.service_id)).exposure == "internet"
    assert await _requests_of(client, x.service_id) == []


# ---------------------------------------------------------------------------
# The applier's own guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"service_id": "other"},
        {"changes": {}},
        {"changes": "internal"},
        {"changes": {"name": "renamed"}},
        {"changes": {"exposure": "public"}},
    ],
    ids=["other_service", "no_changes", "not_an_object", "other_field", "unknown_value"],
)
async def test_a_request_that_does_not_say_what_to_change_is_not_applied(
    client: AsyncClient, payload: dict[str, Any]
) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        row.payload = {**row.payload, **payload}
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    service = await stored(client, x.service_id)
    assert (service.exposure, service.name) == ("internet", "payments")


async def test_the_applier_compares_the_revision_itself(client: AsyncClient) -> None:
    """Whoever calls it: the decision path compares first, so the applier's
    own comparison is reached only by calling it directly."""
    from services import change_request_service as crs
    from services.service_attribute_changes import apply_service_attribute_request
    from tests._change_requests import bump_revision
    from tests._check_policies import principal

    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        await bump_revision(session, x.w.org.id)
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        with pytest.raises(crs.ChangeRequestRevisionConflict):
            await apply_service_attribute_request(
                session, await principal(session, x.w.child_admin2), row
            )
        await session.rollback()
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_reading_where_the_service_is_locks_it_until_the_decision_ends(
    client: AsyncClient,
) -> None:
    """The group the decider and the requester are judged on is the group the
    change is applied in: an owner move waits for the decision."""
    from sqlalchemy.exc import DBAPIError

    from services.service_attribute_changes import service_group

    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        assert await service_group(session, row) == x.w.child.id
        async with factory_of(client)() as mover:
            with pytest.raises(DBAPIError):
                await mover.execute(
                    select(Service.id)
                    .where(Service.id == x.service_id)
                    .with_for_update(nowait=True)
                )
            await mover.rollback()
        await session.rollback()


# ---------------------------------------------------------------------------
# PR #858 review: principals under the service lock, organization moves,
# the recorded values, requests that follow the owner, the full count
# ---------------------------------------------------------------------------


async def _admin_of(client: AsyncClient, user_id: uuid.UUID, group_id: uuid.UUID) -> None:
    from tests._helpers import make_membership

    async with factory_of(client)() as session:
        user = await session.get(User, user_id)
        team = await session.get(Team, group_id)
        assert user is not None and team is not None
        await make_membership(session, user=user, team=team, role="group_admin")


async def _move_and_demote_while_holding_the_service(
    client: AsyncClient,
    x: ServiceWorld,
    call: Any,
    *,
    demoted: uuid.UUID,
    to_group: uuid.UUID,
) -> Any:
    """Hold the service row, start *call*, wait until it waits on the
    service, then move the service to *to_group* (where it already is, for a
    demotion alone) and demote *demoted* there in the same commit. The
    organization row stays free throughout."""
    async with factory_of(client)() as holder:
        await holder.execute(select(Service.id).where(Service.id == x.service_id).with_for_update())
        task = asyncio.create_task(call())
        await _until_a_waiter(client)
        await holder.execute(
            update(Service).where(Service.id == x.service_id).values(owner_group_id=to_group)
        )
        await holder.execute(
            update(Membership)
            .where(Membership.user_id == demoted, Membership.team_id == to_group)
            .values(role="developer")
        )
        await holder.commit()
        return await task


async def test_a_decider_demoted_on_the_new_owner_while_the_decision_waits_is_refused(
    client: AsyncClient,
) -> None:
    """The decider administers ``child`` and ``sibling``. While the decision
    waits for the service row, the service moves to ``sibling`` and the
    decider is demoted there: judged as they are now on the group the locked
    row names, they may not approve."""
    x = await seed_service_world(client)
    await x_unlink(client, x)
    await _admin_of(client, x.w.child_admin2.id, x.w.sibling.id)
    await _admin_of(client, x.w.child_admin.id, x.w.sibling.id)
    request_id = await _requested(client, x, exposure="internal")
    response = await _move_and_demote_while_holding_the_service(
        client,
        x,
        lambda: decide(client, x.w.child_admin2, request_id),
        demoted=x.w.child_admin2.id,
        to_group=x.w.sibling.id,
    )
    _problem(response, 403, "not_group_admin")
    assert (await stored(client, x.service_id)).exposure == "internet"
    [request] = await _requests_of(client, x.service_id)
    assert (request.state, request.group_id) == ("pending", x.w.sibling.id)


async def test_a_super_admin_demoted_while_the_decision_waits_does_not_approve(
    client: AsyncClient,
) -> None:
    """Group roles are read from the database at each check, but the super
    admin flag is the principal's. Read before the service lock, a super admin
    demoted while the decision waited would still reach every group and
    approve. Read after it, they no longer see the request (404)."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as holder:
        await holder.execute(select(Service.id).where(Service.id == x.service_id).with_for_update())
        task = asyncio.create_task(decide(client, x.w.super_admin, request_id))
        await _until_a_waiter(client)
        await holder.execute(
            update(User).where(User.id == x.w.super_admin.id).values(is_superuser=False)
        )
        await holder.commit()
        response = await task
    assert response.status_code == 404, response.text
    assert (await stored(client, x.service_id)).exposure == "internet"
    [request] = await _requests_of(client, x.service_id)
    assert request.state == "pending"


async def test_a_requester_deactivated_while_the_cancel_waits_does_not_cancel(
    client: AsyncClient,
) -> None:
    """A cancel reads the requester again once the service row is held: one
    deactivated while the cancel waited for it no longer sees the request
    (404), and it stays pending. Read before the service lock, the cancel
    would have gone through on the principal of a user who is gone."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as holder:
        await holder.execute(select(Service.id).where(Service.id == x.service_id).with_for_update())
        task = asyncio.create_task(withdraw(client, x.w.child_admin, request_id))
        await _until_a_waiter(client)
        await holder.execute(
            update(User).where(User.id == x.w.child_admin.id).values(is_active=False)
        )
        await holder.commit()
        response = await task
    assert response.status_code == 404, response.text
    [request] = await _requests_of(client, x.service_id)
    assert request.state == "pending"


async def test_a_requester_demoted_on_the_new_owner_while_the_decision_waits_is_409(
    client: AsyncClient,
) -> None:
    x = await seed_service_world(client)
    await x_unlink(client, x)
    await _admin_of(client, x.w.child_admin.id, x.w.sibling.id)
    request_id = await _requested(client, x, exposure="internal")
    response = await _move_and_demote_while_holding_the_service(
        client,
        x,
        lambda: decide(client, x.w.root_admin, request_id),
        demoted=x.w.child_admin.id,
        to_group=x.w.sibling.id,
    )
    _problem(response, 409, "requester_not_authorized")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_a_writer_demoted_while_the_write_waits_for_the_service_is_refused(
    client: AsyncClient,
) -> None:
    """The write holds the organization and waits for the service row, which
    another transaction holds and in which the writer is demoted. Judged again
    under the service lock, the writer is refused (403) and no request is
    opened. (A move while it waits makes the locked read drop the row: 404.)"""
    x = await seed_service_world(client)
    response = await _move_and_demote_while_holding_the_service(
        client,
        x,
        lambda: patch(client, x.w.child_admin, x.service_id, exposure="internal"),
        demoted=x.w.child_admin.id,
        to_group=x.w.child.id,
    )
    assert response.status_code == 403, response.text
    assert await _requests_of(client, x.service_id) == []
    assert (await stored(client, x.service_id)).exposure == "internet"


async def x_unlink(client: AsyncClient, x: ServiceWorld) -> None:
    """Drop the service's link, so it can sit anywhere in the organization."""
    async with factory_of(client)() as session:
        await session.execute(
            delete(ServiceProject).where(ServiceProject.service_id == x.service_id)
        )
        await session.commit()


ORG_MOVE_TYPE = "https://docs.trustedoss.io/errors/service-organization-move-refused"


async def test_a_move_to_another_organization_round_trip(client: AsyncClient) -> None:
    """Refused while the source organization asks for approval, and while a
    request on the service waits whatever the setting; under ``off`` with
    nothing pending it moves there and back as before."""
    from tests._service_attribute_writes import set_approval

    x = await seed_service_world(client)
    # The destination asks for no approval, so the way back is open too.
    async with factory_of(client)() as session:
        await set_mode(session, x.w.other_org.id, "off")
    request_id = await _requested(client, x, exposure="internal")
    await x_unlink(client, x)

    async def move(group_id: uuid.UUID) -> Any:
        return await patch(client, x.w.super_admin, x.service_id, owner_group_id=str(group_id))

    refused = await move(x.w.other_group.id)
    assert refused.status_code == 409, refused.text
    assert refused.json()["type"] == ORG_MOVE_TYPE
    assert "asks for approval" in refused.json()["detail"]

    await set_approval(client, x, "off")
    refused = await move(x.w.other_group.id)
    assert refused.status_code == 409, refused.text
    assert refused.json()["type"] == ORG_MOVE_TYPE
    assert "waiting" in refused.json()["detail"]
    assert (await stored(client, x.service_id)).organization_id == x.w.org.id

    assert (await withdraw(client, x.w.child_admin, request_id)).status_code == 200
    there = await move(x.w.other_group.id)
    assert there.status_code == 200, there.text
    assert (await stored(client, x.service_id)).organization_id == x.w.other_org.id
    back = await move(x.w.child.id)
    assert back.status_code == 200, back.text
    service = await stored(client, x.service_id)
    assert (service.organization_id, service.owner_group_id) == (x.w.org.id, x.w.child.id)


async def test_a_move_inside_the_organization_is_not_refused(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    await _requested(client, x, exposure="internal")
    moved = await patch(client, x.w.root_admin, x.service_id, owner_group_id=str(x.w.root.id))
    assert moved.status_code == 200, moved.text


async def test_a_service_changed_after_the_request_is_not_applied(client: AsyncClient) -> None:
    """The revision did not move (the value was written past the API), but
    the service no longer has the value the decider judged from."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        await session.execute(
            update(Service).where(Service.id == x.service_id).values(exposure="unknown")
        )
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert "no longer" in response.json()["detail"]
    assert (await stored(client, x.service_id)).exposure == "unknown"


async def test_a_request_without_its_previous_values_is_not_applied(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        row.payload = {**row.payload, "previous": {}}
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_a_project_linked_after_the_request_opened_is_not_applied(
    client: AsyncClient,
) -> None:
    """The decider approved the change for the projects linked when the
    request opened. A project linked directly since (it raises its tier, so
    no request) would widen what the approval reaches: refused."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    [request] = await _requests_of(client, x.service_id)
    assert request.payload["linked_projects"]["count"] == 1
    assert len(request.payload["linked_projects"]["sha256"]) == 64
    assert str(x.w.p_grand.id) not in str(request.payload)
    async with factory_of(client)() as session:
        project = await make_project(session, team=x.w.empty)
    linked = await client.post(
        f"/v1/services/{x.service_id}/projects",
        json={"project_id": str(project.id)},
        headers=bearer(x.w.child_admin),
    )
    assert linked.status_code == 201, linked.text
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert "linked projects changed" in response.json()["detail"]
    assert (await stored(client, x.service_id)).exposure == "internet"
    [request] = await _requests_of(client, x.service_id)
    assert request.state == "pending"


async def test_a_project_replaced_after_the_request_opened_is_not_applied(
    client: AsyncClient,
) -> None:
    """Same count, other projects: the hash tells them apart."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        project = await make_project(session, team=x.w.empty)
        await session.execute(
            update(ServiceProject)
            .where(ServiceProject.service_id == x.service_id)
            .values(project_id=project.id)
        )
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_a_request_without_its_linked_projects_is_not_applied(client: AsyncClient) -> None:
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    async with factory_of(client)() as session:
        row = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert row is not None
        row.payload = {k: v for k, v in row.payload.items() if k != "linked_projects"}
        await session.commit()
    response = await decide(client, x.w.child_admin2, request_id)
    _problem(response, 409, "apply_unavailable")
    assert (await stored(client, x.service_id)).exposure == "internet"


async def test_pending_requests_follow_a_move_to_a_sibling_at_once(client: AsyncClient) -> None:
    """Moved from ``child`` to ``sibling``: the request is re-pointed in the
    move itself, so ``sibling``'s admin reads it and ``child``'s other admin
    no longer does, before anybody decides."""
    x = await seed_service_world(client)
    request_id = await _requested(client, x, exposure="internal")
    await x_unlink(client, x)
    moved = await patch(client, x.w.root_admin, x.service_id, owner_group_id=str(x.w.sibling.id))
    assert moved.status_code == 200, moved.text
    [request] = await _requests_of(client, x.service_id)
    assert (request.group_id, request.state) == (x.w.sibling.id, "pending")
    url = f"/v1/change-requests/{request_id}"
    assert (await client.get(url, headers=bearer(x.w.child_admin2))).status_code == 404
    assert (await client.get(url, headers=bearer(x.w.sibling_admin))).status_code == 200
    # The requester administers child only: sibling's admin may not apply it.
    _problem(await decide(client, x.w.sibling_admin, request_id), 409, "requester_not_authorized")


async def test_the_request_counts_every_linked_project(client: AsyncClient) -> None:
    """An archived linked project is in no visible count, but it is linked:
    the decider sees the whole reach, as a number."""
    from models import Project
    from tests._helpers import make_project

    x = await seed_service_world(client)
    async with factory_of(client)() as session:
        team = await session.get(Team, x.w.grand.id)
        assert team is not None
        extra = await make_project(session, team=team)
        session.add(ServiceProject(service_id=x.service_id, project_id=extra.id))
        await session.commit()
        await session.execute(
            update(Project).where(Project.id == extra.id).values(archived_at=datetime.now(UTC))
        )
        await session.commit()
    detail = await client.get(f"/v1/services/{x.service_id}", headers=bearer(x.w.child_admin))
    assert detail.json()["linked_project_count"] == 1
    response = await patch(client, x.w.child_admin, x.service_id, exposure="internal")
    assert response.status_code == 202, response.text
    assert response.json()["affected_project_count"] == 2
    [request] = await _requests_of(client, x.service_id)
    assert request.payload["affected_project_count"] == 2
    assert str(extra.id) not in str(request.payload)
