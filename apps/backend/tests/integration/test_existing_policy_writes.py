# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The existing policy write paths behind change requests (unit 4-05b), on
real Postgres.

Seven paths: ``gate_policies`` team PUT, organization PUT and team DELETE; a
not-applicable declaration; designating, replacing and revoking a baseline
key. For each:

* ``loosening_only``: a loosening write answers 202 with the request and
  changes nothing, not even the revision; another administrator's approval
  applies it and raises the revision; a direct write in between makes the
  approval refuse (409 ``revision_conflict``) and leaves the request pending;
  a write that does not loosen applies at once and raises the revision.
* ``all``: a write that does not loosen is a request too.
* ``off``: the loosening write applies at once, and raises the revision.
* With change requests switched off a write that needs one is refused.

Then: authority over every group the write changes (a root administrator who
is a viewer of a child), a target moved between request and decision, the
group move and delete previews with their audit rows, and a baseline key
lifecycle. Byte-identical ``off`` answers are in
``test_existing_policy_writes_golden.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select

from models import AuditLog
from models.change_request import ChangeRequest
from tests._db_required import migrate_to_head
from tests._existing_policy_writes import (
    BLOCKED,
    OBSERVED,
    WritesWorld,
    bearer,
    decide,
    declaration,
    declare,
    designate,
    designations,
    factory_of,
    gate_delete,
    gate_org_put,
    gate_put,
    gate_row,
    org_revision,
    put_declaration,
    put_gate_row,
    revoke,
    seed_designation,
    seed_writes_world,
    set_approval,
)

pytestmark = pytest.mark.integration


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
def requests_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")


# ---------------------------------------------------------------------------
# The paths as scenarios
# ---------------------------------------------------------------------------

Write = Callable[[AsyncClient, WritesWorld, dict[str, Any]], Awaitable[Response]]
Setup = Callable[[AsyncClient, WritesWorld, dict[str, Any]], Awaitable[None]]
State = Callable[[AsyncClient, WritesWorld], Awaitable[Any]]


async def _nothing(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> None:
    return None


@dataclass(frozen=True)
class Path:
    name: str
    kind: str
    requester: str
    approver: str
    direct_status: int
    #: Prepares and makes a loosening write.
    setup_loosen: Setup
    loosen: Write
    #: Prepares and makes a write that does not loosen.
    setup_other: Setup
    other: Write
    #: What the path changes, read behind the API.
    state: State
    #: The group a request is decided in (None: organization-wide).
    group: Callable[[WritesWorld], Any]

    def user(self, x: WritesWorld, who: str) -> Any:
        return getattr(x.w, who)

    def __str__(self) -> str:
        return self.name


async def _gate_loose(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    # The deployment blocks a flagged malicious package; a group turning it
    # off loosens itself and every group below it.
    return await gate_put(client, x.w.child_admin, x.w.child, malicious_blocks=False)


async def _gate_tight(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    # No EPSS condition by default; a threshold only adds blocking.
    return await gate_put(client, x.w.child_admin, x.w.child, epss_threshold=0.5)


async def _gate_state(client: AsyncClient, x: WritesWorld) -> Any:
    return await gate_row(client, x.w.org.id, x.w.child.id)


async def _org_loose(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await gate_org_put(client, x.w.super_admin, x.w.org, reachable_critical_only=True)


async def _org_tight(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await gate_org_put(
        client, x.w.super_admin, x.w.org, approval_required_statuses=["suppressed"]
    )


async def _org_state(client: AsyncClient, x: WritesWorld) -> Any:
    return await gate_row(client, x.w.org.id, None)


async def _strict_child_row(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> None:
    await put_gate_row(client, x.w.org.id, x.w.child.id, epss_threshold=0.3)


async def _lax_child_row(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> None:
    await put_gate_row(client, x.w.org.id, x.w.child.id, malicious_blocks=False)


async def _gate_drop(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await gate_delete(client, x.w.child_admin, x.w.child)


async def _declare_blocked(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True)


async def _declared_before(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> None:
    await put_declaration(client, x.w.p_grand.id, BLOCKED, x.w.child_admin2)


async def _withdraw(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, False, "it runs now")


async def _na_state(client: AsyncClient, x: WritesWorld) -> Any:
    return await declaration(client, x.w.p_grand.id, BLOCKED)


async def _designate_blocked(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)


async def _designate_observed(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
    return await designate(client, x.w.child_admin, x.w.p_grand, OBSERVED, x.key1)


async def _keys_state(client: AsyncClient, x: WritesWorld) -> Any:
    return (
        await designations(client, x.w.p_grand.id, BLOCKED),
        await designations(client, x.w.p_grand.id, OBSERVED),
    )


def _seeded(check_type: str) -> Setup:
    async def setup(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> None:
        ctx["designation"] = await seed_designation(client, x.w.p_grand.id, check_type, x.key1)

    return setup


def _replace(check_type: str) -> Write:
    async def write(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
        return await designate(
            client, x.w.child_admin, x.w.p_grand, check_type, x.key2, ctx["designation"]
        )

    return write


def _revoke(check_type: str) -> Write:
    async def write(client: AsyncClient, x: WritesWorld, ctx: dict[str, Any]) -> Response:
        return await revoke(client, x.w.child_admin, x.w.p_grand, check_type, ctx["designation"])

    return write


PATHS = (
    Path(
        "gate_put",
        "gate_policy",
        "child_admin",
        "child_admin2",
        200,
        _nothing,
        _gate_loose,
        _nothing,
        _gate_tight,
        _gate_state,
        lambda x: x.w.child.id,
    ),
    Path(
        "gate_org_put",
        "gate_policy",
        "super_admin",
        "super_admin2",
        200,
        _nothing,
        _org_loose,
        _nothing,
        _org_tight,
        _org_state,
        lambda x: None,
    ),
    Path(
        "gate_delete",
        "gate_policy",
        "child_admin",
        "child_admin2",
        204,
        _strict_child_row,
        _gate_drop,
        _lax_child_row,
        _gate_drop,
        _gate_state,
        lambda x: x.w.child.id,
    ),
    Path(
        "not_applicable",
        "not_applicable",
        "child_admin",
        "child_admin2",
        200,
        _nothing,
        _declare_blocked,
        _declared_before,
        _withdraw,
        _na_state,
        lambda x: x.w.grand.id,
    ),
    Path(
        "designate",
        "baseline_key",
        "child_admin",
        "child_admin2",
        201,
        _nothing,
        _designate_blocked,
        _nothing,
        _designate_observed,
        _keys_state,
        lambda x: x.w.grand.id,
    ),
    Path(
        "replace",
        "baseline_key",
        "child_admin",
        "child_admin2",
        201,
        _seeded(BLOCKED),
        _replace(BLOCKED),
        _seeded(OBSERVED),
        _replace(OBSERVED),
        _keys_state,
        lambda x: x.w.grand.id,
    ),
    Path(
        "revoke",
        "baseline_key",
        "child_admin",
        "child_admin2",
        204,
        _seeded(BLOCKED),
        _revoke(BLOCKED),
        _seeded(OBSERVED),
        _revoke(OBSERVED),
        _keys_state,
        lambda x: x.w.grand.id,
    ),
)


async def _request(client: AsyncClient, request_id: Any) -> ChangeRequest:
    async with factory_of(client)() as session:
        row: ChangeRequest = (
            await session.execute(
                select(ChangeRequest).where(ChangeRequest.id == uuid.UUID(str(request_id)))
            )
        ).scalar_one()
        return row


async def _requests_of(client: AsyncClient, x: WritesWorld) -> list[ChangeRequest]:
    async with factory_of(client)() as session:
        return list(
            (
                await session.execute(
                    select(ChangeRequest).where(ChangeRequest.organization_id == x.w.org.id)
                )
            )
            .scalars()
            .all()
        )


async def _requested(
    client: AsyncClient, path: Path, x: WritesWorld, ctx: dict[str, Any]
) -> dict[str, Any]:
    await path.setup_loosen(client, x, ctx)
    response = await path.loosen(client, x, ctx)
    assert response.status_code == 202, response.text
    body: dict[str, Any] = response.json()
    return body


# ---------------------------------------------------------------------------
# Per path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_a_loosening_write_opens_a_request_and_changes_nothing(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    await path.setup_loosen(client, x, ctx)
    before, revision = await path.state(client, x), await org_revision(client, x)
    response = await path.loosen(client, x, ctx)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["outcome"] == "requested"
    assert body["classification"] == "loosening"
    assert body["loosened_count"] >= 1 and body["loosened"]
    assert body["policy_revision"] == revision
    assert await path.state(client, x) == before
    assert await org_revision(client, x) == revision
    request = await _request(client, body["change_request_id"])
    assert request.state == "pending"
    assert request.target_kind == path.kind
    assert request.classification == "loosening"
    assert request.base_revision == revision
    assert request.group_id == path.group(x)
    assert request.requested_by_user_id == path.user(x, path.requester).id


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_another_administrator_approves_and_it_applies(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    body = await _requested(client, path, x, ctx)
    before, revision = await path.state(client, x), await org_revision(client, x)
    own = await decide(client, path.user(x, path.requester), body["change_request_id"])
    assert own.status_code == 403, own.text
    approved = await decide(client, path.user(x, path.approver), body["change_request_id"])
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "applied"
    assert await path.state(client, x) != before
    assert await org_revision(client, x) == revision + 1


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_a_direct_write_in_between_refuses_the_approval(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    body = await _requested(client, path, x, ctx)
    before = await path.state(client, x)
    # A tightening write somewhere else in the organization applies directly
    # and moves the revision.
    other = await gate_put(client, x.w.sibling_admin, x.w.sibling, epss_threshold=0.2)
    assert other.status_code == 200, other.text
    response = await decide(client, path.user(x, path.approver), body["change_request_id"])
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "revision_conflict"
    assert (await _request(client, body["change_request_id"])).state == "pending"
    assert await path.state(client, x) == before


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_a_write_that_does_not_loosen_applies_at_once(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    await path.setup_other(client, x, ctx)
    before, revision = await path.state(client, x), await org_revision(client, x)
    response = await path.other(client, x, ctx)
    assert response.status_code == path.direct_status, response.text
    assert await path.state(client, x) != before
    assert await org_revision(client, x) == revision + 1
    assert await _requests_of(client, x) == []


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_all_turns_every_write_into_a_request(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client, mode="all")
    ctx: dict[str, Any] = {}
    await path.setup_other(client, x, ctx)
    before, revision = await path.state(client, x), await org_revision(client, x)
    response = await path.other(client, x, ctx)
    assert response.status_code == 202, response.text
    assert response.json()["classification"] == "other"
    assert await path.state(client, x) == before
    assert await org_revision(client, x) == revision
    (request,) = await _requests_of(client, x)
    assert request.classification == "other" and request.target_kind == path.kind


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_off_applies_a_loosening_write_and_raises_the_revision(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client, mode="off")
    ctx: dict[str, Any] = {}
    await path.setup_loosen(client, x, ctx)
    before, revision = await path.state(client, x), await org_revision(client, x)
    response = await path.loosen(client, x, ctx)
    assert response.status_code == path.direct_status, response.text
    assert await path.state(client, x) != before
    assert await org_revision(client, x) == revision + 1
    assert await _requests_of(client, x) == []


async def _gate_audits(client: AsyncClient, x: WritesWorld) -> list[str]:
    async with factory_of(client)() as session:
        rows = await session.execute(
            select(AuditLog.action)
            .where(
                AuditLog.target_table == "gate_policies",
                AuditLog.actor_user_id == x.w.child_admin.id,
            )
            .order_by(AuditLog.created_at)
        )
        return list(rows.scalars())


@pytest.mark.parametrize("mode", ["off", "loosening_only"])
async def test_a_gate_policy_write_that_changes_nothing_leaves_the_revision(
    client: AsyncClient, requests_on: None, mode: str
) -> None:
    """The answer and the audit row are those of any save; the revision, which
    would refuse the approvals waiting on it, stays."""
    x = await seed_writes_world(client, mode=mode)
    admin, group = x.w.child_admin, x.w.child
    values: dict[str, Any] = {
        "epss_threshold": 0.5,
        "approval_required_statuses": ["not_affected"],
    }
    start = await org_revision(client, x)
    first = await gate_put(client, admin, group, name="n", **values)
    assert first.status_code == 200, first.text
    assert await org_revision(client, x) == start + 1

    again = await gate_put(client, admin, group, name="n", **values)
    assert again.status_code == 200, again.text
    assert again.json() == {**first.json(), "updated_at": again.json()["updated_at"]}
    assert again.headers["ETag"] != first.headers["ETag"]
    assert await org_revision(client, x) == start + 1
    assert await _gate_audits(client, x) == ["create", "update"]

    # Each part that does change moves it, the name included: an approved
    # request writes the name it was made with.
    changes: list[dict[str, Any]] = [
        {"name": "m"},
        {"epss_threshold": 0.4},
        {"reachable_critical_only": False},
        {"malicious_blocks": True},
    ]
    if mode == "off":
        changes += [
            {"reachable_critical_only": True},
            {"malicious_blocks": False},
            {"approval_required_statuses": None},
        ]
    body: dict[str, Any] = {"name": "n", **values}
    for count, change in enumerate(changes, start=2):
        body.update(change)
        assert (await gate_put(client, admin, group, **body)).status_code == 200
        assert await org_revision(client, x) == start + count, change
        # The same body again changes nothing.
        assert (await gate_put(client, admin, group, **body)).status_code == 200
        assert await org_revision(client, x) == start + count, change


@pytest.mark.parametrize(
    "stored", [["not_affected", "false_positive"], ["not_affected", "false_positive"] * 2], ids=str
)
async def test_a_gate_policy_save_that_only_reorders_leaves_the_revision(
    client: AsyncClient, requests_on: None, stored: list[str]
) -> None:
    """A save writes the statuses sorted and once each. A row stored in
    another order, which only a write outside the API leaves, says the same."""
    x = await seed_writes_world(client)
    group = x.w.child
    await put_gate_row(client, x.w.org.id, group.id, approval_required_statuses=stored)
    start = await org_revision(client, x)
    for order in (sorted(set(stored)), sorted(set(stored), reverse=True)):
        saved = await gate_put(client, x.w.child_admin, group, approval_required_statuses=order)
        assert saved.status_code == 200, saved.text
        row = await gate_row(client, x.w.org.id, group.id)
        assert row[3] == ["false_positive", "not_affected"]
        assert await org_revision(client, x) == start
    # One status more is a change.
    more = [*stored, "suppressed"]
    saved = await gate_put(client, x.w.child_admin, group, approval_required_statuses=more)
    assert saved.status_code == 200, saved.text
    assert await org_revision(client, x) == start + 1


async def test_an_empty_gate_policy_row_made_and_removed_leaves_the_revision(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client, mode="off")
    start = await org_revision(client, x)
    assert (await gate_put(client, x.w.child_admin, x.w.child)).status_code == 200
    assert await gate_row(client, x.w.org.id, x.w.child.id) == (None, None, None, None)
    assert (await gate_delete(client, x.w.child_admin, x.w.child)).status_code == 204
    assert await gate_row(client, x.w.org.id, x.w.child.id) is None
    assert await org_revision(client, x) == start
    assert await _gate_audits(client, x) == ["create", "delete"]


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_with_change_requests_off_a_loosening_write_is_refused(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, path: Path
) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    await path.setup_loosen(client, x, ctx)
    before, revision = await path.state(client, x), await org_revision(client, x)
    response = await path.loosen(client, x, ctx)
    assert response.status_code == 409, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["reason"] == "change_requests_disabled"
    assert await path.state(client, x) == before
    assert await org_revision(client, x) == revision


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_a_second_loosening_write_meets_the_open_request(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    await _requested(client, path, x, ctx)
    again = await path.loosen(client, x, ctx)
    assert again.status_code == 409, again.text
    assert again.json()["reason"] == "already_open"
    assert len(await _requests_of(client, x)) == 1


# ---------------------------------------------------------------------------
# What each path records
# ---------------------------------------------------------------------------


async def test_the_gate_policy_request_names_every_group_it_loosens(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    response = await gate_put(client, x.w.child_admin, x.w.child, malicious_blocks=False)
    body = response.json()
    loosened = {(item["group_id"], item["field"]) for item in body["loosened"]}
    # The group, the group below it with a project, and the empty one.
    assert loosened == {
        (str(group.id), "malicious_blocks") for group in (x.w.child, x.w.grand, x.w.empty)
    }
    assert body["affected_project_count"] == 1
    assert body["loosened_project_count"] == 1
    request = await _request(client, body["change_request_id"])
    assert request.payload["operation"] == "upsert"
    assert request.payload["values"]["malicious_blocks"] is False
    assert request.payload["previous"] is None


async def test_the_organization_default_loosens_even_with_no_group_below(
    client: AsyncClient, requests_on: None
) -> None:
    from tests._check_policies import set_mode
    from tests._helpers import make_organization

    x = await seed_writes_world(client)
    async with factory_of(client)() as session:
        bare = await make_organization(session)
        await set_mode(session, bare.id, "loosening_only")
    response = await gate_org_put(client, x.w.super_admin, bare, reachable_critical_only=True)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["loosened"] == [
        {
            "group_id": None,
            "field": "reachable_critical_only",
            "before": False,
            "after": True,
            "hidden": False,
        }
    ]
    assert body["affected_project_count"] == 0


async def test_a_declaration_on_a_gate_that_does_not_block_applies_at_once(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    response = await declare(client, x.w.child_admin, x.w.p_grand, OBSERVED, True)
    assert response.status_code == 200, response.text
    assert response.json()["not_applicable"] is True
    assert await _requests_of(client, x) == []


async def test_the_declaration_request_carries_what_it_declares(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    response = await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True, "no code")
    body = response.json()
    assert body["loosened"] == [
        {
            "group_id": str(x.w.grand.id),
            "project_id": str(x.w.p_grand.id),
            "field": "not_applicable",
            "before": False,
            "after": True,
            "hidden": False,
        }
    ]
    request = await _request(client, body["change_request_id"])
    assert request.target_id == x.w.p_grand.id and request.target_key == BLOCKED
    assert request.payload["not_applicable"] is True
    assert request.payload["reason"] == "no code"
    assert request.payload["enforcement_mode"] == "block"
    assert [item["project_id"] for item in request.payload["loosened"]] == [str(x.w.p_grand.id)]
    assert request.justification == "no code"
    approved = await decide(client, x.w.child_admin2, body["change_request_id"])
    assert approved.status_code == 200, approved.text
    # The requester is who declared it.
    assert await declaration(client, x.w.p_grand.id, BLOCKED) == (
        True,
        "no code",
        x.w.child_admin.id,
    )


async def test_a_declaration_that_changes_nothing_opens_nothing_under_all(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client, mode="all")
    revision = await org_revision(client, x)
    response = await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, False)
    assert response.status_code == 200, response.text
    assert await _requests_of(client, x) == []
    assert await org_revision(client, x) == revision


async def test_an_approved_designation_is_made_by_the_requester(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    body = (await designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)).json()
    request = await _request(client, body["change_request_id"])
    assert request.payload["operation"] == "designate"
    assert request.payload["api_key_id"] == str(x.key1)
    assert request.justification == "push job on main"
    assert (await decide(client, x.w.child_admin2, request.id)).status_code == 200
    assert await designations(client, x.w.p_grand.id, BLOCKED) == [
        (x.key1, True, x.w.child_admin.id, None, None)
    ]


async def test_a_designation_request_still_answers_the_designation_refusals(
    client: AsyncClient, requests_on: None
) -> None:
    """A request is opened only for a designation that would be made now."""
    x = await seed_writes_world(client)
    await seed_designation(client, x.w.p_grand.id, BLOCKED, x.key1)
    response = await designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)
    assert response.status_code == 409, response.text
    assert await _requests_of(client, x) == []


async def test_an_approval_refuses_a_designation_that_no_longer_holds(
    client: AsyncClient, requests_on: None
) -> None:
    """The applier repeats the designation's checks: a key that became
    read-only meanwhile is refused (409) and the request stays pending."""
    from sqlalchemy import update

    from models import APIKey

    x = await seed_writes_world(client)
    body = (await designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)).json()
    async with factory_of(client)() as session:
        await session.execute(
            update(APIKey).where(APIKey.id == x.key1).values(permission_breadth="read_only")
        )
        await session.commit()
    response = await decide(client, x.w.child_admin2, body["change_request_id"])
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "apply_unavailable"
    assert (await _request(client, body["change_request_id"])).state == "pending"
    assert await designations(client, x.w.p_grand.id, BLOCKED) == []


async def test_an_approved_revocation_is_made_by_the_requester(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    designation = await seed_designation(client, x.w.p_grand.id, BLOCKED, x.key1)
    body = (await revoke(client, x.w.child_admin, x.w.p_grand, BLOCKED, designation)).json()
    request = await _request(client, body["change_request_id"])
    assert request.payload["operation"] == "revoke"
    assert request.payload["designation_id"] == str(designation)
    assert body["loosened"][0]["before"] == str(x.key1)
    assert body["loosened"][0]["after"] is None
    assert (await decide(client, x.w.child_admin2, request.id)).status_code == 200
    assert await designations(client, x.w.p_grand.id, BLOCKED) == [
        (x.key1, False, None, x.w.child_admin.id, "manual")
    ]


# ---------------------------------------------------------------------------
# Authority over every group the write changes
# ---------------------------------------------------------------------------


async def test_a_root_administrator_who_views_a_child_cannot_change_it_through_the_root(
    client: AsyncClient, requests_on: None
) -> None:
    """Outside ``off`` a root row write that changes the child's resolved
    policy needs administration of the child too, whether it loosens or not."""
    x = await seed_writes_world(client)
    mixed = x.root_admin_child_viewer
    revision = await org_revision(client, x)
    for body in ({"malicious_blocks": False}, {"epss_threshold": 0.5}):
        response = await gate_put(client, mixed, x.w.root, **body)
        assert response.status_code == 403, response.text
        assert response.json()["reason"] == "not_group_admin"
    assert await gate_row(client, x.w.org.id, x.w.root.id) is None
    assert await _requests_of(client, x) == []
    assert await org_revision(client, x) == revision
    # A sole administrator of the whole tree may.
    allowed = await gate_put(client, x.w.root_admin, x.w.root, epss_threshold=0.5)
    assert allowed.status_code == 200, allowed.text


async def test_off_keeps_the_existing_authority(client: AsyncClient, requests_on: None) -> None:
    """With ``off`` the path authorizes as it did before stage 4."""
    x = await seed_writes_world(client, mode="off")
    response = await gate_put(client, x.root_admin_child_viewer, x.w.root, epss_threshold=0.5)
    assert response.status_code == 200, response.text


async def test_the_deciders_need_every_group_the_request_changes(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    body = (await gate_put(client, x.w.root_admin, x.w.root, malicious_blocks=False)).json()
    # A root administrator who is a viewer of the child sees the request but
    # may not approve a change the child takes.
    refused = await decide(client, x.root_admin_child_viewer, body["change_request_id"])
    assert refused.status_code == 403, refused.text
    assert await gate_row(client, x.w.org.id, x.w.root.id) is None
    approved = await decide(client, x.w.super_admin, body["change_request_id"])
    assert approved.status_code == 200, approved.text


async def test_a_project_change_is_decided_by_an_administrator_of_its_group(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    body = (await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True)).json()
    for stranger, status in ((x.w.sibling_admin, 404), (x.w.viewer, 403)):
        response = await decide(client, stranger, body["change_request_id"])
        assert response.status_code == status, response.text
    assert await declaration(client, x.w.p_grand.id, BLOCKED) is None


# ---------------------------------------------------------------------------
# A target moved between request and decision
# ---------------------------------------------------------------------------


async def test_a_project_whose_group_moved_is_decided_where_it_is_now(
    client: AsyncClient, requests_on: None
) -> None:
    """``grand`` moves from under ``child`` to under ``sibling`` while a
    declaration on its project waits. ``child``'s administrators no longer
    reach the project (404); ``sibling``'s do, and meet the revision the move
    raised (409); the request stays with the project's group."""
    x = await seed_writes_world(client)
    body = (await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True)).json()
    moved = await client.post(
        f"/v1/admin/teams/{x.w.grand.id}/reparent",
        json={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    assert moved.status_code == 200, moved.text
    old = await decide(client, x.w.child_admin2, body["change_request_id"])
    assert old.status_code == 404, old.text
    new = await decide(client, x.w.sibling_admin, body["change_request_id"])
    assert new.status_code == 409, new.text
    assert new.json()["reason"] == "revision_conflict"
    request = await _request(client, body["change_request_id"])
    assert request.state == "pending"
    assert request.group_id == x.w.grand.id
    assert await declaration(client, x.w.p_grand.id, BLOCKED) is None


async def test_a_gate_policy_request_judged_before_a_move_does_not_apply_after_it(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    body = (await gate_put(client, x.w.child_admin, x.w.child, malicious_blocks=False)).json()
    moved = await client.post(
        f"/v1/admin/teams/{x.w.child.id}/reparent",
        json={"new_parent_id": None},
        headers=bearer(x.w.super_admin),
    )
    assert moved.status_code == 200, moved.text
    response = await decide(client, x.w.child_admin2, body["change_request_id"])
    assert response.status_code == 409 and response.json()["reason"] == "revision_conflict"


# ---------------------------------------------------------------------------
# Group move and group delete: preview and audit, no approval
# ---------------------------------------------------------------------------


async def _audit_of(client: AsyncClient, group_id: uuid.UUID, action: str) -> dict[str, Any]:
    async with factory_of(client)() as session:
        row = (
            await session.execute(
                select(AuditLog.diff)
                .where(
                    AuditLog.target_table == "groups",
                    AuditLog.target_id == str(group_id),
                    AuditLog.action == action,
                )
                .order_by(AuditLog.created_at.desc())
                .limit(1)
            )
        ).scalar_one()
        diff: dict[str, Any] = row
        return diff


async def test_a_move_previews_and_audits_the_projects_it_loosens(
    client: AsyncClient, requests_on: None
) -> None:
    """``child`` sets an EPSS threshold and ``sibling`` none, so moving
    ``grand`` from under ``child`` to under ``sibling`` loosens ``p_grand``."""
    x = await seed_writes_world(client, mode="off")
    await put_gate_row(client, x.w.org.id, x.w.child.id, epss_threshold=0.1)
    url = f"/v1/admin/teams/{x.w.grand.id}/reparent-preview"
    preview = await client.get(
        url, params={"new_parent_id": str(x.w.sibling.id)}, headers=bearer(x.w.super_admin)
    )
    assert preview.status_code == 200, preview.text
    assert preview.json() == {
        "affected_project_count": 1,
        "loosened_project_count": 1,
        "loosened_project_ids": [str(x.w.p_grand.id)],
    }
    # Under child again: nothing moves.
    same = await client.get(
        url, params={"new_parent_id": str(x.w.child.id)}, headers=bearer(x.w.super_admin)
    )
    assert same.json()["loosened_project_count"] == 0
    # A super admin's tool: anybody else does not see the route.
    hidden = await client.get(
        url, params={"new_parent_id": str(x.w.sibling.id)}, headers=bearer(x.w.root_admin)
    )
    assert hidden.status_code == 404
    revision = await org_revision(client, x)
    moved = await client.post(
        f"/v1/admin/teams/{x.w.grand.id}/reparent",
        json={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    assert moved.status_code == 200, moved.text
    diff = await _audit_of(client, x.w.grand.id, "update")
    assert diff["policy_loosened_project_count"] == 1
    assert diff["policy_loosened_project_ids"] == [str(x.w.p_grand.id)]
    assert diff["parent_group_id"] == str(x.w.sibling.id)
    assert await org_revision(client, x) == revision + 1


async def test_a_move_that_tightens_records_none(client: AsyncClient, requests_on: None) -> None:
    x = await seed_writes_world(client, mode="off")
    await put_gate_row(client, x.w.org.id, x.w.sibling.id, epss_threshold=0.1)
    preview = await client.get(
        f"/v1/admin/teams/{x.w.grand.id}/reparent-preview",
        params={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    assert preview.json() == {
        "affected_project_count": 1,
        "loosened_project_count": 0,
        "loosened_project_ids": [],
    }
    await client.post(
        f"/v1/admin/teams/{x.w.grand.id}/reparent",
        json={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    diff = await _audit_of(client, x.w.grand.id, "update")
    assert diff["policy_loosened_project_count"] == 0
    assert diff["policy_loosened_project_ids"] == []


async def test_a_move_preview_counts_the_check_policies_too(
    client: AsyncClient, requests_on: None
) -> None:
    """A per-gate check policy row on ``child`` (cascade on) blocks ``iac``;
    out from under ``child`` the project observes it again."""
    from tests._check_policies import put_row

    x = await seed_writes_world(client, mode="off")
    async with factory_of(client)() as session:
        await put_row(session, x.w.org.id, x.w.child.id, OBSERVED, enforcement_mode="block")
    preview = await client.get(
        f"/v1/admin/teams/{x.w.grand.id}/reparent-preview",
        params={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    assert preview.json()["loosened_project_ids"] == [str(x.w.p_grand.id)]


async def test_a_move_preview_refuses_what_the_move_refuses(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client, mode="off")
    url = f"/v1/admin/teams/{x.w.child.id}/reparent-preview"
    cycle = await client.get(
        url, params={"new_parent_id": str(x.w.grand.id)}, headers=bearer(x.w.super_admin)
    )
    other_org = await client.get(
        url, params={"new_parent_id": str(x.w.other_group.id)}, headers=bearer(x.w.super_admin)
    )
    missing = await client.get(
        f"/v1/admin/teams/{uuid.uuid4()}/reparent-preview", headers=bearer(x.w.super_admin)
    )
    for response, refused_move in (
        (
            cycle,
            await client.post(
                f"/v1/admin/teams/{x.w.child.id}/reparent",
                json={"new_parent_id": str(x.w.grand.id)},
                headers=bearer(x.w.super_admin),
            ),
        ),
        (
            other_org,
            await client.post(
                f"/v1/admin/teams/{x.w.child.id}/reparent",
                json={"new_parent_id": str(x.w.other_group.id)},
                headers=bearer(x.w.super_admin),
            ),
        ),
    ):
        assert response.status_code == refused_move.status_code != 200
    assert missing.status_code == 404


async def test_a_delete_previews_and_audits_the_projects_it_loosens(
    client: AsyncClient, requests_on: None
) -> None:
    """A group that may be deleted holds no live project and no child, so the
    preview is empty and the delete records that."""
    x = await seed_writes_world(client, mode="off")
    await put_gate_row(client, x.w.org.id, x.w.empty.id, epss_threshold=0.1)
    preview = await client.get(
        f"/v1/admin/teams/{x.w.empty.id}/delete-preview", headers=bearer(x.w.super_admin)
    )
    assert preview.status_code == 200, preview.text
    assert preview.json() == {
        "affected_project_count": 0,
        "loosened_project_count": 0,
        "loosened_project_ids": [],
    }
    gone = await client.delete(f"/v1/admin/teams/{x.w.empty.id}", headers=bearer(x.w.super_admin))
    assert gone.status_code == 204, gone.text
    diff = await _audit_of(client, x.w.empty.id, "delete")
    assert diff["policy_loosened_project_count"] == 0
    assert diff["policy_loosened_project_ids"] == []
    missing = await client.get(
        f"/v1/admin/teams/{x.w.empty.id}/delete-preview", headers=bearer(x.w.super_admin)
    )
    assert missing.status_code == 404


async def test_a_delete_preview_names_the_projects_below_that_loosen(
    client: AsyncClient, requests_on: None
) -> None:
    """Below ``child`` (whose delete is refused today) ``p_grand`` would lose
    the threshold ``child`` sets."""
    x = await seed_writes_world(client, mode="off")
    await put_gate_row(client, x.w.org.id, x.w.child.id, epss_threshold=0.1)
    preview = await client.get(
        f"/v1/admin/teams/{x.w.child.id}/delete-preview", headers=bearer(x.w.super_admin)
    )
    assert preview.json() == {
        "affected_project_count": 1,
        "loosened_project_count": 1,
        "loosened_project_ids": [str(x.w.p_grand.id)],
    }


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------


async def test_designate_request_a_revocation_approve_and_designate_again(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client, mode="off")
    first = await designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)
    assert first.status_code == 201, first.text
    designation = uuid.UUID(first.json()["id"])
    await set_approval(client, x, "loosening_only")

    asked = await revoke(client, x.w.child_admin, x.w.p_grand, BLOCKED, designation)
    assert asked.status_code == 202, asked.text
    assert await designations(client, x.w.p_grand.id, BLOCKED) == [
        (x.key1, True, x.w.child_admin.id, None, None)
    ]
    assert (
        await decide(client, x.w.child_admin2, asked.json()["change_request_id"])
    ).status_code == 200
    assert await designations(client, x.w.p_grand.id, BLOCKED) == [
        (x.key1, False, x.w.child_admin.id, x.w.child_admin.id, "manual")
    ]

    again = await designate(client, x.w.child_admin2, x.w.p_grand, BLOCKED, x.key2)
    assert again.status_code == 202, again.text
    assert (
        await decide(client, x.w.child_admin, again.json()["change_request_id"])
    ).status_code == 200
    assert await designations(client, x.w.p_grand.id, BLOCKED) == [
        (x.key1, False, x.w.child_admin.id, x.w.child_admin.id, "manual"),
        (x.key2, True, x.w.child_admin2.id, None, None),
    ]
    # Back to off: a revocation applies at once again.
    await set_approval(client, x, "off")
    current = await client.get(
        f"/v1/projects/{x.w.p_grand.id}/security-checks/{BLOCKED}/baseline-keys",
        headers=bearer(x.w.child_admin),
    )
    active = [item["id"] for item in current.json()["items"] if item["active"]]
    gone = await revoke(client, x.w.child_admin, x.w.p_grand, BLOCKED, uuid.UUID(active[0]))
    assert gone.status_code == 204, gone.text


async def test_declare_through_a_request_withdraw_directly_declare_again(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    asked = await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True)
    assert (
        await decide(client, x.w.child_admin2, asked.json()["change_request_id"])
    ).status_code == 200
    withdrawn = await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, False, "runs now")
    assert withdrawn.status_code == 200 and withdrawn.json()["not_applicable"] is False
    again = await declare(client, x.w.child_admin2, x.w.p_grand, BLOCKED, True)
    assert again.status_code == 202, again.text
    assert (await declaration(client, x.w.p_grand.id, BLOCKED) or (False,))[0] is False


# ---------------------------------------------------------------------------
# The applier on its own, and a write that waited for the organization lock
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS, ids=str)
async def test_the_applier_itself_refuses_a_stale_request(
    client: AsyncClient, requests_on: None, path: Path
) -> None:
    """The decision compares the revision before it calls the applier; the
    applier compares again on the locked row, so a caller that skips the
    decision path still cannot write over a newer policy."""
    from services import change_request_service as crs

    x = await seed_writes_world(client)
    ctx: dict[str, Any] = {}
    body = await _requested(client, path, x, ctx)
    other = await gate_put(client, x.w.sibling_admin, x.w.sibling, epss_threshold=0.2)
    assert other.status_code == 200, other.text
    before = await path.state(client, x)
    handler = crs.target_handler(path.kind)
    assert handler is not None
    async with factory_of(client)() as session:
        request = (
            await session.execute(
                select(ChangeRequest).where(
                    ChangeRequest.id == uuid.UUID(body["change_request_id"])
                )
            )
        ).scalar_one()
        decider = await crs.principal_of(session, path.user(x, path.approver).id)
        assert decider is not None
        with pytest.raises(crs.ChangeRequestRevisionConflict):
            await handler.apply(session, decider, request)
        await session.rollback()
    assert await path.state(client, x) == before


async def _lock_waiters(client: AsyncClient) -> int:
    from sqlalchemy import text

    async with factory_of(client)() as session:
        count: int = (
            await session.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
        ).scalar_one()
        return count


@pytest.mark.parametrize(
    ("label", "expected"),
    [("gate_put", 403), ("not_applicable", 404), ("designate", 404)],
)
async def test_a_write_that_waited_for_the_lock_answers_as_the_caller_is_now(
    client: AsyncClient, requests_on: None, label: str, expected: int
) -> None:
    """A group administrator passes the route's checks, then waits for the
    organization row while their membership is removed. Once the write holds
    the lock it answers as they are now, and nothing is written or asked."""
    import asyncio

    from sqlalchemy import delete

    from models import Membership, Organization

    x = await seed_writes_world(client)
    path = next(p for p in PATHS if p.name == label)
    ctx: dict[str, Any] = {}
    await path.setup_loosen(client, x, ctx)
    before = await path.state(client, x)
    holder = factory_of(client)()
    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == x.w.org.id).with_for_update()
        )
        write = asyncio.ensure_future(path.loosen(client, x, ctx))
        for _ in range(200):
            if await _lock_waiters(client) >= 1:
                break
            await asyncio.sleep(0.05)
        else:
            raise AssertionError("the write never waited for the organization row")
        async with factory_of(client)() as session:
            await session.execute(
                delete(Membership).where(
                    Membership.user_id == x.w.child_admin.id,
                    Membership.group_id == x.w.child.id,
                )
            )
            await session.commit()
        await holder.rollback()
        response = await write
    finally:
        await holder.close()
    assert response.status_code == expected, response.text
    if label == "gate_put":
        # The answer a caller who never administered the group gets, not the
        # later "reaches groups you do not administer" one.
        assert "may not write the gate policy" in response.json()["detail"]
    assert await path.state(client, x) == before
    assert await _requests_of(client, x) == []


async def test_a_project_request_needs_a_requester_who_still_administers_it(
    client: AsyncClient, requests_on: None
) -> None:
    """The requester lost the group administrator role on the project's group
    after asking: the approval answers 409 and nothing changes."""
    from sqlalchemy import update

    from models import Membership

    x = await seed_writes_world(client)
    response = await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True, "no code")
    assert response.status_code == 202, response.text
    async with factory_of(client)() as session:
        await session.execute(
            update(Membership)
            .where(Membership.user_id == x.w.child_admin.id, Membership.group_id == x.w.child.id)
            .values(role="viewer")
        )
        await session.commit()
    approved = await decide(client, x.w.child_admin2, response.json()["change_request_id"])
    assert approved.status_code == 409, approved.text
    assert approved.json()["reason"] == "requester_not_authorized"
    assert (await declaration(client, x.w.p_grand.id, BLOCKED) or (False,))[0] is False
