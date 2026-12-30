# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Policy change requests on real Postgres (stage 4, unit 4-03).

What is pinned here:

* The switch. With ``CHANGE_REQUESTS_ENABLED`` off every route answers as a
  path that does not exist, the approvals queue keeps its old shape, and the
  expiry sweep does nothing.
* The two-person rules: the requester never decides (a super admin included),
  a super admin decides when the only group administrator is the requester,
  two deciders at once end with one decision.
* ``base_revision``: an approval after the organization's policy revision
  moved is refused and changes nothing.
* Fail closed: a kind without an applier is never marked applied.
* Lifecycles (hardening rule 5): create, cancel, create again; create, expire,
  create again, both through the next create and through the sweep.
* Every write commits (rule 6): the reads go through a fresh session, and the
  sweep is run as a task.
* The live CHECKs equal the model's vocabularies (rule 2).

The 404, 403, 409 order across roles and states is in
``test_existence_hide_state_matrix.py``.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser, create_access_token
from models import AuditLog, Organization, User
from models.change_request import (
    CHANGE_REQUEST_CLASSIFICATIONS,
    CHANGE_REQUEST_STATES,
    CHANGE_REQUEST_TARGET_KINDS,
    ChangeRequest,
)
from models.notification import Notification, NotificationPreferences
from schemas.transition_approval import TransitionApprovalOut
from services import change_request_service as crs
from tests._change_requests import (
    RecordingApplier,
    World,
    bump_revision,
    current_revision,
    make_due,
    open_request,
    principal,
    registered,
    seed_world,
    unregistered,
)
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_team, make_user

pytestmark = pytest.mark.integration

PROBLEM_JSON = "application/problem+json"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")


@pytest.fixture
def disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")


def _factory(client: AsyncClient):
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def _world(client: AsyncClient) -> World:
    async with _factory(client)() as session:
        return await seed_world(session)


async def _open(client: AsyncClient, world: World, **kwargs: Any) -> ChangeRequest:
    async with _factory(client)() as session:
        return await open_request(session, world, **kwargs)


async def _fresh(client: AsyncClient, request_id: uuid.UUID) -> ChangeRequest:
    """The row as committed, read through a new session."""
    async with _factory(client)() as session:
        row: ChangeRequest = (
            await session.execute(select(ChangeRequest).where(ChangeRequest.id == request_id))
        ).scalar_one()
        return row


async def _revision(client: AsyncClient, organization_id: uuid.UUID) -> int:
    async with _factory(client)() as session:
        revision: int = (
            await session.execute(
                select(Organization.policy_revision).where(Organization.id == organization_id)
            )
        ).scalar_one()
        return revision


async def _decide(
    client: AsyncClient, user: User, request_id: uuid.UUID, *, approve: bool = True
) -> Any:
    return await client.post(
        f"/v1/change-requests/{request_id}/decision",
        json={"approve": approve, "note": "checked"},
        headers=_bearer(user),
    )


def _not_found_body(path: str) -> dict[str, Any]:
    return {
        "type": "about:blank",
        "title": "Not Found",
        "status": 404,
        "detail": "Not Found",
        "instance": path,
    }


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


async def test_unknown_path_answer_is_what_the_switch_imitates(client: AsyncClient) -> None:
    """The reference the switched-off routes are held to."""
    response = await client.get("/v1/change-requests-that-never-existed")
    assert response.status_code == 404
    assert response.json() == _not_found_body("/v1/change-requests-that-never-existed")


async def test_switched_off_every_route_answers_like_an_unknown_path(
    client: AsyncClient, disabled: None
) -> None:
    world = await _world(client)
    row = await _open(client, world)
    base = f"/v1/change-requests/{row.id}"
    calls = [
        ("GET", "/v1/change-requests", None),
        ("GET", base, None),
        ("POST", f"{base}/decision", {"approve": True}),
        ("POST", f"{base}/cancel", None),
        # A method no route defines: an existing path would answer 405.
        ("DELETE", base, None),
        # A malformed id: an existing route would answer 422.
        ("GET", "/v1/change-requests/not-a-uuid", None),
    ]
    for headers in ({}, _bearer(world.approver)):
        for method, path, body in calls:
            response = await client.request(method, path, json=body, headers=headers)
            assert response.status_code == 404, (method, path, response.text)
            assert response.headers["content-type"] == PROBLEM_JSON
            assert response.json() == _not_found_body(path), (method, path)
    # Nothing was decided or cancelled behind the 404s.
    assert (await _fresh(client, row.id)).state == "pending"


async def test_switched_on_the_routes_exist(client: AsyncClient, enabled: None) -> None:
    """The other half: with the switch on the same calls reach the routes."""
    world = await _world(client)
    row = await _open(client, world)
    base = f"/v1/change-requests/{row.id}"
    assert (await client.get(base)).status_code == 401
    assert (await client.delete(base, headers=_bearer(world.approver))).status_code == 405
    assert (await client.get(base, headers=_bearer(world.approver))).status_code == 200


class _QueueAlone(BaseModel):
    """The approvals queue without anything about change requests."""

    items: list[TransitionApprovalOut]
    total: int
    page: int
    page_size: int


async def test_the_openapi_document_follows_the_switch(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off, ``/openapi.json`` has neither the routes nor the queue's
    ``change_requests`` field; the cached document follows each change."""

    async def shape() -> tuple[list[str], list[str], list[str]]:
        response = await client.get("/openapi.json")
        assert response.status_code == 200
        spec = response.json()
        schemas = spec["components"]["schemas"]
        return (
            sorted(p for p in spec["paths"] if p.startswith("/v1/change-requests")),
            sorted(
                name
                for name in schemas["TransitionApprovalListOut"]["properties"]
                if name.startswith("change_requests")
            ),
            sorted(name for name in schemas if name.startswith("ChangeRequest")),
        )

    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    assert await shape() == ([], [], [])
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    assert await shape() == (
        [
            "/v1/change-requests",
            "/v1/change-requests/{change_request_id}",
            "/v1/change-requests/{change_request_id}/cancel",
            "/v1/change-requests/{change_request_id}/decision",
        ],
        ["change_requests", "change_requests_total"],
        ["ChangeRequestDecisionIn", "ChangeRequestListOut", "ChangeRequestOut"],
    )
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    assert await shape() == ([], [], [])


async def test_switched_off_the_approvals_queue_says_nothing_of_change_requests(
    client: AsyncClient, disabled: None
) -> None:
    world = await _world(client)
    await _open(client, world)
    response = await client.get("/v1/transition-approvals", headers=_bearer(world.approver))
    assert response.status_code == 200
    assert set(response.json()) == {"items", "total", "page", "page_size"}
    # Byte for byte what a model without the fields serializes.
    assert _QueueAlone.model_validate_json(response.content).model_dump_json().encode() == (
        response.content
    )


async def test_switched_on_the_approvals_queue_lists_pending_change_requests(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    row = await _open(client, world)
    decided = await _open(client, world, target_id=uuid.uuid4())
    async with _factory(client)() as session:
        await crs.decide_request(
            session, await principal(session, world.approver), decided.id, approve=False
        )

    mine = await client.get("/v1/transition-approvals", headers=_bearer(world.approver))
    ids = [item["id"] for item in mine.json()["change_requests"]]
    assert str(row.id) in ids
    assert str(decided.id) not in ids  # pending only

    stranger = await client.get("/v1/transition-approvals", headers=_bearer(world.sibling_admin))
    assert str(row.id) not in [i["id"] for i in stranger.json()["change_requests"]]


async def test_switched_off_the_sweep_does_nothing(client: AsyncClient, disabled: None) -> None:
    from tasks.change_request_expiry import change_request_expiry_task

    world = await _world(client)
    row = await _open(client, world)
    async with _factory(client)() as session:
        await make_due(session, row.id)
    assert change_request_expiry_task.run() == {"enabled": False, "skipped_reason": "disabled"}
    assert (await _fresh(client, row.id)).state == "pending"


# ---------------------------------------------------------------------------
# Deciding
# ---------------------------------------------------------------------------


async def test_approval_applies_raises_the_revision_and_tells_the_requester(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    row = await _open(client, world)
    before = await _revision(client, world.org.id)
    with registered("service_attribute") as applier:
        response = await _decide(client, world.approver, row.id)
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "applied"
    assert applier.calls == [row.id]

    fresh = await _fresh(client, row.id)
    assert fresh.state == "applied"
    assert fresh.decided_by_user_id == world.approver.id
    assert fresh.closed_at is not None
    assert await _revision(client, world.org.id) == before + 1
    async with _factory(client)() as session:
        org = await session.get(Organization, world.org.id)
        assert org is not None and org.settings[f"probe_{row.id}"] == {"epss_threshold": 0.9}
        note = (
            await session.execute(
                select(Notification).where(
                    Notification.user_id == world.requester.id,
                    Notification.target_id == row.id,
                )
            )
        ).scalar_one()
        assert note.kind == "change_request_decided"
        assert note.message_key == "change_request_applied"
        audit = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.target_table == "change_requests",
                        AuditLog.target_id == str(row.id),
                        AuditLog.action == "update",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert audit and all(a.group_id == world.group.id for a in audit)


async def test_rejection_changes_only_the_request(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    row = await _open(client, world)
    before = await _revision(client, world.org.id)
    with registered("service_attribute") as applier:
        response = await _decide(client, world.approver, row.id, approve=False)
    assert response.status_code == 200
    assert (await _fresh(client, row.id)).state == "rejected"
    assert applier.calls == []
    assert await _revision(client, world.org.id) == before


async def test_the_requester_cannot_decide(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    row = await _open(client, world)
    with registered("service_attribute") as applier:
        for approve in (True, False):
            response = await _decide(client, world.requester, row.id, approve=approve)
            assert response.status_code == 403
            assert response.json()["reason"] == "self_decision"
    assert applier.calls == []
    assert (await _fresh(client, row.id)).state == "pending"


async def test_a_super_admin_decides_when_the_requester_is_the_only_group_admin(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    async with _factory(client)() as session:
        lone = await make_team(session, organization=world.org)
        await make_membership(session, user=world.requester, team=lone, role="group_admin")
        await make_membership(session, user=world.developer, team=lone, role="developer")
    row = await _open(client, world, group=lone)
    with registered("service_attribute"):
        assert (await _decide(client, world.developer, row.id)).status_code == 403
        response = await _decide(client, world.super_admin, row.id)
    assert response.status_code == 200, response.text
    fresh = await _fresh(client, row.id)
    assert fresh.state == "applied"
    assert fresh.decided_by_user_id == world.super_admin.id


async def test_a_super_admins_own_request_is_refused_and_another_decides(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    row = await _open(
        client,
        world,
        requester=world.super_admin,
        target_kind="org_setting",
        organization_wide=True,
        payload={"policy_change_approval": "off"},
    )
    with registered("org_setting") as applier:
        own = await _decide(client, world.super_admin, row.id)
        assert own.status_code == 403
        assert own.json()["reason"] == "self_decision"
        # An organization-wide request is not a group administrator's.
        assert (await _decide(client, world.approver, row.id)).status_code == 404
        other = await _decide(client, world.second_super_admin, row.id)
    assert other.status_code == 200, other.text
    assert applier.calls == [row.id]


async def test_an_approval_after_the_revision_moved_is_refused_and_changes_nothing(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    first = await _open(client, world)
    second = await _open(client, world, target_id=uuid.uuid4())
    assert first.base_revision == second.base_revision
    with registered("service_attribute") as applier:
        assert (await _decide(client, world.approver, first.id)).status_code == 200
        revision = await _revision(client, world.org.id)
        response = await _decide(client, world.approver, second.id)
    assert response.status_code == 409
    assert response.json()["reason"] == "revision_conflict"
    assert applier.calls == [first.id]
    assert (await _fresh(client, second.id)).state == "pending"
    assert await _revision(client, world.org.id) == revision


async def test_a_kind_without_an_applier_is_never_marked_applied(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    row = await _open(client, world, target_kind="service_attribute", target_id=uuid.uuid4())
    before = await _revision(client, world.org.id)
    with unregistered("service_attribute"):
        assert "service_attribute" not in crs.registered_target_kinds()
        response = await _decide(client, world.approver, row.id)
    assert response.status_code == 409
    assert response.json()["reason"] == "apply_unavailable"
    fresh = await _fresh(client, row.id)
    assert fresh.state == "pending"
    assert fresh.decided_by_user_id is None
    assert await _revision(client, world.org.id) == before
    # Rejecting needs no applier.
    assert (await _decide(client, world.approver, row.id, approve=False)).status_code == 200
    assert (await _fresh(client, row.id)).state == "rejected"


async def test_an_approval_commits_when_the_requester_is_not_notified(
    client: AsyncClient, enabled: None
) -> None:
    """The decision's own commit, not the notification's: with in-app
    notifications off nothing else commits the session."""
    world = await _world(client)
    async with _factory(client)() as session:
        session.add(NotificationPreferences(user_id=world.requester.id, in_app_enabled=False))
        await session.commit()
    row = await _open(client, world)
    with registered("service_attribute"):
        assert (await _decide(client, world.approver, row.id)).status_code == 200
    assert (await _fresh(client, row.id)).state == "applied"
    async with _factory(client)() as session:
        told = (
            (await session.execute(select(Notification).where(Notification.target_id == row.id)))
            .scalars()
            .all()
        )
    assert told == []


async def test_only_a_super_admin_decides_an_organization_wide_request(
    client: AsyncClient,
) -> None:
    """The decider check of an organization-wide request on its own, without
    the visibility check in front of it (hardening rule 8). Anybody else gets
    the 404 the visibility check gives (unit 4-05a, 4-03 review)."""
    world = await _world(client)
    async with _factory(client)() as session:
        for user in (world.approver, world.viewer):
            with pytest.raises(crs.ChangeRequestNotFound):
                await crs._authorize_decider(
                    session, await principal(session, user), None, uuid.uuid4()
                )
        await crs._authorize_decider(
            session, await principal(session, world.super_admin), None, uuid.uuid4()
        )


async def test_every_target_kind_has_its_applier_outside_tests() -> None:
    """Unit 4-05a registers check_policy and org_setting, unit 4-05b
    gate_policy, not_applicable and baseline_key, D3-9 service_attribute and
    service_link."""
    assert crs.registered_target_kinds() == frozenset(
        {
            "check_policy",
            "org_setting",
            "gate_policy",
            "not_applicable",
            "baseline_key",
            "service_attribute",
            "service_link",
            "source_match",
        }
    )
    assert crs.registered_target_kinds() == frozenset(CHANGE_REQUEST_TARGET_KINDS)


async def test_two_deciders_at_once_end_with_one_decision(
    client: AsyncClient, enabled: None
) -> None:
    """The first decision holds the organization and request rows while it
    applies; the second is shown to be waiting on the organization row, which
    every decision takes first (unit 4-05a lock order), before the first is
    let go."""
    world = await _world(client)
    async with _factory(client)() as session:
        second_admin = await make_user(session)
        await make_membership(session, user=second_admin, team=world.group, role="group_admin")
    row = await _open(client, world)
    before = await _revision(client, world.org.id)
    entered = asyncio.Event()
    observed_waiter = False

    async def slow_apply(session: AsyncSession, actor: CurrentUser, request: ChangeRequest) -> None:
        nonlocal observed_waiter
        entered.set()
        async with _factory(client)() as probe:
            for _ in range(100):
                waiting = (
                    await probe.execute(
                        text(
                            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                            " AND query ILIKE '%FROM organizations%FOR UPDATE%'"
                            " AND datname = current_database()"
                        )
                    )
                ).scalar_one()
                # The activity view is a snapshot per transaction: end it.
                await probe.rollback()
                if waiting:
                    observed_waiter = True
                    break
                await asyncio.sleep(0.05)
        await RecordingApplier()(session, actor, request)

    async def decide(user: User, wait: bool) -> Any:
        if wait:
            await entered.wait()
        async with _factory(client)() as session:
            actor = await principal(session, user)
            try:
                return await crs.decide_request(session, actor, row.id, approve=True)
            except crs.ChangeRequestError as exc:
                return exc

    with registered("service_attribute", applier=slow_apply):
        results = await asyncio.gather(decide(world.approver, False), decide(second_admin, True))

    assert observed_waiter, "the second decision never waited on the organization lock"
    applied = [r for r in results if isinstance(r, ChangeRequest)]
    refused = [r for r in results if isinstance(r, crs.ChangeRequestError)]
    assert len(applied) == 1 and len(refused) == 1
    assert isinstance(refused[0], crs.ChangeRequestClosed)
    assert await _revision(client, world.org.id) == before + 1


@contextmanager
def target_in(
    where: Callable[[], uuid.UUID | None], kind: str = "service_attribute"
) -> Iterator[tuple[RecordingApplier, list[uuid.UUID]]]:
    """A test-only handler for ``kind`` whose target is in ``where()`` now."""
    applier = RecordingApplier()
    reads: list[uuid.UUID] = []

    async def current_group(session: AsyncSession, request: ChangeRequest) -> uuid.UUID | None:
        reads.append(request.id)
        return where()

    crs.load_appliers()
    previous = crs.target_handler(kind)
    crs.unregister_target_handler(kind)
    crs.register_target_handler(kind, crs.TargetHandler(apply=applier, current_group=current_group))
    try:
        yield applier, reads
    finally:
        crs.unregister_target_handler(kind)
        if previous is not None:
            crs.register_target_handler(kind, previous)


async def _listed(client: AsyncClient, user: User) -> tuple[list[str], list[str]]:
    """The ids ``user`` sees in the change request list and the approvals queue."""
    listed = await client.get("/v1/change-requests", headers=_bearer(user))
    queue = await client.get("/v1/transition-approvals", headers=_bearer(user))
    return (
        [i["id"] for i in listed.json()["items"]],
        [i["id"] for i in queue.json()["change_requests"]],
    )


async def test_a_target_that_moved_is_authorized_where_it_is_now(
    client: AsyncClient, enabled: None
) -> None:
    """A project-like target that moved to another group is decided by that
    group's administrators, read under the lock: the approver of the old group
    gets the 404 of a stranger, and the stored group follows the target (kept,
    audited) so the lists show the request where it is now."""
    world = await _world(client)
    row = await _open(client, world, target_kind="service_attribute", target_id=uuid.uuid4())
    assert str(row.id) in (await _listed(client, world.approver))[0]
    with target_in(lambda: world.sibling.id) as (applier, reads):
        response = await _decide(client, world.approver, row.id)
        assert reads == [row.id]  # under the lock only
        assert response.status_code == 404
        assert applier.calls == []
        fresh = await _fresh(client, row.id)
        assert fresh.state == "pending"
        assert fresh.group_id == world.sibling.id
        async with _factory(client)() as session:
            audit = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.target_table == "change_requests",
                        AuditLog.target_id == str(row.id),
                        AuditLog.action == "update",
                    )
                )
            ).scalar_one()
        assert audit.group_id == world.sibling.id
        assert audit.diff["group_id"] == str(world.sibling.id)
        for ids in await _listed(client, world.approver):
            assert str(row.id) not in ids
        for ids in await _listed(client, world.sibling_admin):
            assert str(row.id) in ids
        # The old group's approver no longer reads it; the new group's decides.
        stale = await client.get(f"/v1/change-requests/{row.id}", headers=_bearer(world.approver))
        assert stale.status_code == 404
        assert (await _decide(client, world.sibling_admin, row.id)).status_code == 200
    assert applier.calls == [row.id]


async def test_a_group_admin_does_not_decide_a_request_that_became_organization_wide(
    client: AsyncClient, enabled: None
) -> None:
    """A move to organization-wide answers the 404 of a move to a group the
    caller cannot see (unit 4-05a, 4-03 review), not a 403 that would say the
    request is still there."""
    world = await _world(client)
    row = await _open(client, world, target_kind="service_attribute", target_id=uuid.uuid4())
    with target_in(lambda: None) as (applier, _reads):
        response = await _decide(client, world.approver, row.id)
        assert response.status_code == 404
        assert response.json()["reason"] == "not_found"
        assert applier.calls == []
        fresh = await _fresh(client, row.id)
        assert fresh.state == "pending" and fresh.group_id is None
        assert (await _decide(client, world.super_admin, row.id)).status_code == 200
    assert applier.calls == [row.id]


async def test_the_requester_does_not_cancel_where_they_no_longer_see_the_target(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    row = await _open(client, world, target_kind="service_attribute", target_id=uuid.uuid4())
    with target_in(lambda: world.sibling.id):
        response = await client.post(
            f"/v1/change-requests/{row.id}/cancel", headers=_bearer(world.requester)
        )
    assert response.status_code == 404
    fresh = await _fresh(client, row.id)
    assert fresh.state == "pending" and fresh.group_id == world.sibling.id


async def test_the_requester_cancels_their_own_organization_wide_request(
    client: AsyncClient, enabled: None
) -> None:
    """Without being a super admin, and without seeing it any other way."""
    world = await _world(client)
    row = await _open(client, world, organization_wide=True)
    path = f"/v1/change-requests/{row.id}"
    assert (await client.get(path, headers=_bearer(world.requester))).status_code == 404
    for ids in await _listed(client, world.requester):
        assert str(row.id) not in ids
    assert (await _decide(client, world.requester, row.id)).status_code == 404
    other = await client.post(f"{path}/cancel", headers=_bearer(world.approver))
    assert other.status_code == 404
    own = await client.post(f"{path}/cancel", headers=_bearer(world.requester))
    assert own.status_code == 200, own.text
    assert own.json()["state"] == "cancelled"
    assert (await _fresh(client, row.id)).state == "cancelled"


async def test_a_change_computed_before_another_approval_is_refused(
    client: AsyncClient, enabled: None
) -> None:
    """The writer computed the change at one revision and saved it after an
    approval moved the revision: the request carries the revision it was
    computed against, and approving it is refused."""
    world = await _world(client)
    async with _factory(client)() as session:
        computed_at = await current_revision(session, world.org.id)
        await bump_revision(session, world.org.id)
    row = await _open(client, world, base_revision=computed_at)
    assert row.base_revision == computed_at
    with registered("service_attribute") as applier:
        response = await _decide(client, world.approver, row.id)
    assert response.status_code == 409
    assert response.json()["reason"] == "revision_conflict"
    assert applier.calls == []
    assert (await _fresh(client, row.id)).state == "pending"


async def test_a_negative_base_revision_is_invalid(client: AsyncClient) -> None:
    world = await _world(client)
    with pytest.raises(crs.ChangeRequestInvalid):
        await _open(client, world, base_revision=-1)


async def test_a_failing_notification_leaves_the_decision_and_its_answer(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import notification_service

    async def refuse(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("notification store down")

    monkeypatch.setattr(notification_service, "create_notification", refuse)
    world = await _world(client)
    row = await _open(client, world)
    with registered("service_attribute"):
        response = await _decide(client, world.approver, row.id)
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "applied"
    assert response.json()["decided_by_user_id"] == str(world.approver.id)
    assert (await _fresh(client, row.id)).state == "applied"


async def test_a_request_expired_by_the_next_create_tells_its_requester(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    first = await _open(client, world)
    async with _factory(client)() as session:
        await make_due(session, first.id)
    await _open(client, world, requester=world.approver)
    async with _factory(client)() as session:
        note = (
            await session.execute(
                select(Notification).where(
                    Notification.user_id == world.requester.id,
                    Notification.target_id == first.id,
                )
            )
        ).scalar_one()
    assert note.message_key == "change_request_expired"


async def test_a_hidden_and_a_missing_request_take_the_same_queries(client: AsyncClient) -> None:
    """The visibility is in the query that fetches the request, so a caller
    cannot tell a request it may not see from one that does not exist by
    what the server does for it."""
    world = await _world(client)
    row = await _open(client, world)
    statements: list[str] = []

    def count(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        statements.append(statement)

    async with _factory(client)() as session:
        actor = await principal(session, world.sibling_admin)
        engine = session.bind.sync_engine  # type: ignore[union-attr]
        event.listen(engine, "before_cursor_execute", count)
        try:
            shapes = []
            for request_id in (row.id, uuid.uuid4()):
                statements.clear()
                with pytest.raises(crs.ChangeRequestNotFound):
                    await crs.get_request(session, actor, request_id)
                shapes.append(list(statements))
        finally:
            event.remove(engine, "before_cursor_execute", count)
    assert len(shapes[0]) == 1
    assert shapes[0] == shapes[1]


# ---------------------------------------------------------------------------
# Reading and cancelling
# ---------------------------------------------------------------------------


async def test_reading_follows_the_group(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    row = await _open(client, world)
    path = f"/v1/change-requests/{row.id}"
    for user in (world.viewer, world.developer, world.approver, world.super_admin):
        assert (await client.get(path, headers=_bearer(user))).status_code == 200
    for user in (world.sibling_admin, world.other_org_admin):
        response = await client.get(path, headers=_bearer(user))
        assert response.status_code == 404
        assert response.json()["reason"] == "not_found"
        listed = await client.get("/v1/change-requests", headers=_bearer(user))
        assert str(row.id) not in [i["id"] for i in listed.json()["items"]]
    listed = await client.get(
        "/v1/change-requests", params={"state": "pending"}, headers=_bearer(world.viewer)
    )
    assert str(row.id) in [i["id"] for i in listed.json()["items"]]
    closed_only = await client.get(
        "/v1/change-requests", params={"state": "applied"}, headers=_bearer(world.viewer)
    )
    assert str(row.id) not in [i["id"] for i in closed_only.json()["items"]]


async def test_only_the_requester_cancels(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    row = await _open(client, world)
    path = f"/v1/change-requests/{row.id}/cancel"
    other = await client.post(path, headers=_bearer(world.approver))
    assert other.status_code == 403
    assert other.json()["reason"] == "not_requester"
    own = await client.post(path, headers=_bearer(world.requester))
    assert own.status_code == 200
    fresh = await _fresh(client, row.id)
    assert fresh.state == "cancelled" and fresh.closed_at is not None
    assert fresh.decided_by_user_id is None
    again = await client.post(path, headers=_bearer(world.requester))
    assert again.status_code == 409
    assert again.json()["reason"] == "already_closed"
    late = await _decide(client, world.approver, row.id)
    assert late.status_code == 409 and late.json()["reason"] == "already_closed"


# ---------------------------------------------------------------------------
# Lifecycles (rule 5)
# ---------------------------------------------------------------------------


async def test_create_cancel_create(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    first = await _open(client, world)
    with pytest.raises(crs.ChangeRequestAlreadyOpen):
        await _open(client, world)
    async with _factory(client)() as session:
        await crs.cancel_request(session, await principal(session, world.requester), first.id)
    second = await _open(client, world)
    assert second.id != first.id
    assert (await _fresh(client, first.id)).state == "cancelled"
    assert (await _fresh(client, second.id)).state == "pending"


async def test_create_expire_create_through_the_next_create(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    first = await _open(client, world)
    async with _factory(client)() as session:
        await make_due(session, first.id)
    second = await _open(client, world)
    assert (await _fresh(client, first.id)).state == "expired"
    assert (await _fresh(client, second.id)).state == "pending"


async def test_create_expire_create_through_the_sweep(client: AsyncClient, enabled: None) -> None:
    from tasks.change_request_expiry import change_request_expiry_task

    world = await _world(client)
    first = await _open(client, world)
    async with _factory(client)() as session:
        await make_due(session, first.id)
    # Due but not yet swept: no decision.
    late = await _decide(client, world.approver, first.id)
    assert late.status_code == 409 and late.json()["reason"] == "expired"

    summary = change_request_expiry_task.run()
    assert summary["enabled"] is True and summary["expired"] >= 1

    fresh = await _fresh(client, first.id)
    assert fresh.state == "expired" and fresh.closed_at is not None
    async with _factory(client)() as session:
        audit = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "change_requests",
                    AuditLog.target_id == str(first.id),
                    AuditLog.request_id == crs.EXPIRY_AUDIT_REQUEST_ID,
                )
            )
        ).scalar_one()
        assert audit.group_id == world.group.id
        assert audit.diff["state"] == "expired"
        note = (
            await session.execute(
                select(Notification).where(
                    Notification.user_id == world.requester.id,
                    Notification.target_id == first.id,
                )
            )
        ).scalar_one()
        assert note.message_key == "change_request_expired"
    # A second run finds nothing more to do for it.
    change_request_expiry_task.run()
    assert (await _fresh(client, first.id)).closed_at == fresh.closed_at

    second = await _open(client, world)
    assert (await _fresh(client, second.id)).state == "pending"


async def test_the_sweep_commits_when_the_requester_is_not_notified(
    client: AsyncClient, enabled: None
) -> None:
    """The sweep's own commit, not the notification's (rule 6, rule 8)."""
    from tasks.change_request_expiry import change_request_expiry_task

    world = await _world(client)
    async with _factory(client)() as session:
        session.add(NotificationPreferences(user_id=world.requester.id, in_app_enabled=False))
        await session.commit()
    row = await _open(client, world)
    async with _factory(client)() as session:
        await make_due(session, row.id)
    change_request_expiry_task.run()
    assert (await _fresh(client, row.id)).state == "expired"


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


async def test_the_live_checks_equal_the_model(client: AsyncClient) -> None:
    expected = {
        "ck_change_requests_target_kind": CHANGE_REQUEST_TARGET_KINDS,
        "ck_change_requests_classification": CHANGE_REQUEST_CLASSIFICATIONS,
        "ck_change_requests_state": CHANGE_REQUEST_STATES,
    }
    async with _factory(client)() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE contype = 'c' AND conrelid = 'change_requests'::regclass"
                )
            )
        ).all()
    live = {name: definition for name, definition in rows}
    for name, values in expected.items():
        assert set(re.findall(r"'([a-z_]+)'::", live[name])) == set(values), name


async def test_the_database_refuses_a_second_pending_request_on_one_target(
    client: AsyncClient,
) -> None:
    """The index, not only the service: two writers racing past the service's
    read would otherwise both insert."""
    from sqlalchemy.exc import IntegrityError

    world = await _world(client)
    row = await _open(client, world)
    async with _factory(client)() as session:
        session.add(
            ChangeRequest(
                organization_id=row.organization_id,
                group_id=row.group_id,
                target_kind=row.target_kind,
                target_id=row.target_id,
                target_key=row.target_key,
                payload={},
                base_revision=0,
                classification="loosening",
                expires_at=row.expires_at,
            )
        )
        with pytest.raises(IntegrityError, match="uq_change_requests_one_pending"):
            await session.commit()


async def test_a_group_of_another_organization_is_refused(client: AsyncClient) -> None:
    from sqlalchemy.exc import IntegrityError

    world = await _world(client)
    async with _factory(client)() as session:
        actor = await principal(session, world.requester)
        with pytest.raises(IntegrityError, match="fk_change_requests_group"):
            await crs.create_request(
                session,
                actor,
                organization_id=world.org.id,
                group_id=world.other_org_group.id,
                target_kind="service_attribute",
                target_id=world.other_org_group.id,
                payload={},
                classification="loosening",
                base_revision=0,
            )


async def test_the_decision_payload_is_strict(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    row = await _open(client, world)
    response = await client.post(
        f"/v1/change-requests/{row.id}/decision",
        content=json.dumps({"approve": True, "apply_anyway": True}),
        headers={**_bearer(world.approver), "Content-Type": "application/json"},
    )
    assert response.status_code == 422
