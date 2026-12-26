# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-05b, the PR #842 review items.

* A key narrowed to read-only or revoked takes effect at once in every
  approval mode, and the gate it was a baseline key of fails closed: no
  upload of any key counts as evidence for it afterwards.
* A declaration or designation made directly while its gate observes or
  warns does not survive a later policy write that makes the gate block
  unapproved: that write counts as loosening for the project.
* A designation refuses a project archived while it waited for the
  organization row.
* Deleting a group takes the organization row before the group row.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select, text, update

from models import APIKey, Organization, Project, Team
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
    seed_designation,
    seed_writes_world,
)

pytestmark = pytest.mark.integration

MODES = ("off", "loosening_only", "all")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def requests_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")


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


async def _lock_waiters(client: AsyncClient) -> int:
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


async def _until_a_waiter(client: AsyncClient) -> None:
    for _ in range(200):
        if await _lock_waiters(client) >= 1:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("nothing ever waited for the organization row")


# ---------------------------------------------------------------------------
# 1. Key narrowed or revoked: immediate, and the gate fails closed
# ---------------------------------------------------------------------------


async def _baseline_reasons(client: AsyncClient, x: WritesWorld, key_id: uuid.UUID) -> tuple:
    """What the upload path would say of an upload by ``key_id`` to the
    blocking gate now: empty is the only answer that lets a run count as
    baseline evidence (and so close findings)."""
    from services.security_check_access import KeyGrant, assess_baseline

    async with factory_of(client)() as session:
        key = await session.get(APIKey, key_id)
        project = await session.get(Project, x.w.p_grand.id)
        assert key is not None and project is not None
        assessment = await assess_baseline(
            session, key=KeyGrant.of(key), project=project, check_type=BLOCKED, trigger="push"
        )
        return assessment.reasons


@pytest.mark.parametrize("action", ("narrow", "revoke"))
@pytest.mark.parametrize("mode", MODES)
async def test_a_key_restriction_takes_effect_at_once_and_the_gate_fails_closed(
    client: AsyncClient, requests_on: None, mode: str, action: str
) -> None:
    x = await seed_writes_world(client, mode=mode)
    await seed_designation(client, x.w.p_grand.id, BLOCKED, x.key1)
    assert await _baseline_reasons(client, x, x.key1) == ()
    if action == "narrow":
        response = await client.patch(
            f"/v1/api-keys/{x.key1}",
            json={"permission_breadth": "read_only"},
            headers=bearer(x.w.child_admin),
        )
        assert response.status_code == 200, response.text
    else:
        response = await client.delete(f"/v1/api-keys/{x.key1}", headers=bearer(x.w.child_admin))
        assert response.status_code == 204, response.text
    # At once, whatever the approval mode: nothing waits for a second person.
    assert await _requests_of(client, x) == []
    [(key, active, _by, _revoked_by, reason)] = await designations(client, x.w.p_grand.id, BLOCKED)
    if action == "narrow":
        assert (active, reason) == (False, "key_narrowed_read_only")
    # Fails closed: neither the old key nor any other counts as evidence, so
    # no upload can close the gate's findings until a new key is designated
    # (which, on a blocking gate, is itself a change request).
    assert await _baseline_reasons(client, x, x.key1) != ()
    assert await _baseline_reasons(client, x, x.key2) == ("not_designated_key",)


# ---------------------------------------------------------------------------
# 2. Pre-positioned exemptions
# ---------------------------------------------------------------------------


def _group_gate(group: Any, check_type: str) -> str:
    return f"/v1/check-policies/groups/{group.id}/gates/{check_type}"


def _org_gate(org: Any, check_type: str) -> str:
    return f"/v1/check-policies/organizations/{org.id}/gates/{check_type}"


async def _exempt(client: AsyncClient, x: WritesWorld, how: str) -> None:
    """An exemption on the observing gate, made directly (it does not loosen
    anything while the gate does not block)."""
    if how == "declaration":
        response = await declare(client, x.w.child_admin, x.w.p_grand, OBSERVED, True)
    else:
        response = await designate(client, x.w.child_admin, x.w.p_grand, OBSERVED, x.key1)
    assert response.status_code in (200, 201), response.text


@pytest.mark.parametrize("how", ("declaration", "designation"))
@pytest.mark.parametrize("scope", ("group", "organization"))
async def test_making_a_gate_block_over_an_unapproved_exemption_is_a_loosening(
    client: AsyncClient, requests_on: None, scope: str, how: str
) -> None:
    x = await seed_writes_world(client)
    await _exempt(client, x, how)
    if scope == "group":
        response = await client.put(
            _group_gate(x.w.child, OBSERVED),
            json={"enforcement_mode": "block"},
            headers=bearer(x.w.child_admin),
        )
    else:
        response = await client.put(
            _org_gate(x.w.org, OBSERVED),
            json={"enforcement_mode": "block"},
            headers=bearer(x.w.super_admin),
        )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["classification"] == "loosening"
    exemptions = [item for item in body["loosened"] if item.get("project_id")]
    assert exemptions == [
        {
            "group_id": str(x.w.grand.id),
            "project_id": str(x.w.p_grand.id),
            "field": "enforcement_mode",
            "before": "observe",
            "after": "block",
            "hidden": False,
        }
    ]
    assert body["loosened_project_count"] >= 1
    [request] = await _requests_of(client, x)
    assert [item["project_id"] for item in request.payload["loosened"]] == [str(x.w.p_grand.id)]


@pytest.mark.parametrize("scope", ("group", "organization"))
async def test_making_a_gate_block_with_no_exemption_applies_at_once(
    client: AsyncClient, requests_on: None, scope: str
) -> None:
    """The control: the same write is a tightening when no project is exempt."""
    x = await seed_writes_world(client)
    if scope == "group":
        response = await client.put(
            _group_gate(x.w.child, OBSERVED),
            json={"enforcement_mode": "block"},
            headers=bearer(x.w.child_admin),
        )
    else:
        response = await client.put(
            _org_gate(x.w.org, OBSERVED),
            json={"enforcement_mode": "block"},
            headers=bearer(x.w.super_admin),
        )
    assert response.status_code == 200, response.text
    assert response.json()["classification"] == "other"


async def test_off_keeps_the_old_answer_over_an_exemption(
    client: AsyncClient, requests_on: None
) -> None:
    """Under ``off`` the write applies and answers as before 4-05b."""
    x = await seed_writes_world(client, mode="off")
    await _exempt(client, x, "declaration")
    response = await client.put(
        _group_gate(x.w.child, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.child_admin),
    )
    assert response.status_code == 200, response.text
    assert response.json()["classification"] == "other"
    assert response.json()["loosened"] == []


async def _approved_declaration_then_observe(
    client: AsyncClient, x: WritesWorld, how: str = "declaration"
) -> None:
    """Declared (or designated) on a blocking gate through a request, then
    the gate stops blocking (also through a request)."""
    put = await client.put(
        _group_gate(x.w.child, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.child_admin),
    )
    assert put.status_code == 200, put.text
    if how == "declaration":
        asked = await declare(client, x.w.child_admin, x.w.p_grand, OBSERVED, True)
    else:
        asked = await designate(client, x.w.child_admin, x.w.p_grand, OBSERVED, x.key1)
    assert asked.status_code == 202, asked.text
    approved = await decide(client, x.w.child_admin2, asked.json()["change_request_id"])
    assert approved.status_code == 200, approved.text
    if how == "declaration":
        assert (await declaration(client, x.w.p_grand.id, OBSERVED))[0] is True
    dropped = await client.delete(_group_gate(x.w.child, OBSERVED), headers=bearer(x.w.child_admin))
    assert dropped.status_code == 202, dropped.text
    applied = await decide(client, x.w.child_admin2, dropped.json()["change_request_id"])
    assert applied.status_code == 200, applied.text


@pytest.mark.parametrize("how", ("declaration", "designation"))
async def test_an_exemption_approved_through_a_request_does_not_count(
    client: AsyncClient, requests_on: None, how: str
) -> None:
    """After the gate stops blocking and blocks again, the approved
    declaration or designation asks for nothing."""
    x = await seed_writes_world(client)
    await _approved_declaration_then_observe(client, x, how)
    again = await client.put(
        _group_gate(x.w.child, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.child_admin),
    )
    assert again.status_code == 200, again.text
    assert again.json()["classification"] == "other"


async def test_a_withdrawn_and_redeclared_exemption_counts_again(
    client: AsyncClient, requests_on: None
) -> None:
    """The approval belongs to the declaration it made: withdrawn and made
    again directly while the gate observes, the declaration is unapproved."""
    x = await seed_writes_world(client)
    await _approved_declaration_then_observe(client, x)
    withdrawn = await declare(client, x.w.child_admin, x.w.p_grand, OBSERVED, False)
    assert withdrawn.status_code == 200, withdrawn.text
    again = await declare(client, x.w.child_admin, x.w.p_grand, OBSERVED, True)
    assert again.status_code == 200, again.text
    response = await client.put(
        _group_gate(x.w.child, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.child_admin),
    )
    assert response.status_code == 202, response.text


async def test_an_approved_reason_change_does_not_approve_the_exemption(
    client: AsyncClient, requests_on: None
) -> None:
    """Under ``all`` a reason-only edit of a direct declaration is an
    ``other`` request; its approver saw a wording change, so the declaration
    stays unapproved and a later block still counts it."""
    from models import ProjectSecurityCheckSetting
    from tests._existing_policy_writes import set_approval

    x = await seed_writes_world(client)
    await _exempt(client, x, "declaration")
    await set_approval(client, x, "all")
    edited = await declare(client, x.w.child_admin, x.w.p_grand, OBSERVED, True, "reworded reason")
    assert edited.status_code == 202, edited.text
    assert edited.json()["classification"] == "other"
    approved = await decide(client, x.w.child_admin2, edited.json()["change_request_id"])
    assert approved.status_code == 200, approved.text
    async with factory_of(client)() as session:
        setting = await session.get(ProjectSecurityCheckSetting, (x.w.p_grand.id, OBSERVED))
    assert setting is not None
    assert (setting.reason, setting.change_request_id) == ("reworded reason", None)
    response = await client.put(
        _group_gate(x.w.child, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.child_admin),
    )
    assert response.status_code == 202, response.text
    assert response.json()["classification"] == "loosening"
    assert [
        item["project_id"] for item in response.json()["loosened"] if item.get("project_id")
    ] == [str(x.w.p_grand.id)]


async def test_a_move_preview_names_an_unapproved_exemption(
    client: AsyncClient, requests_on: None
) -> None:
    """Moving ``grand`` under a group whose gate blocks would neutralise the
    new block for ``p_grand``'s direct declaration: the preview names it."""
    x = await seed_writes_world(client, mode="off")
    await _exempt(client, x, "declaration")
    put = await client.put(
        _group_gate(x.w.sibling, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.sibling_admin),
    )
    assert put.status_code == 200, put.text
    preview = await client.get(
        f"/v1/admin/teams/{x.w.grand.id}/reparent-preview",
        params={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    assert preview.status_code == 200, preview.text
    assert preview.json()["loosened_project_ids"] == [str(x.w.p_grand.id)]


async def _archive(client: AsyncClient, x: WritesWorld) -> None:
    response = await client.delete(
        f"/v1/projects/{x.w.p_grand.id}", headers=bearer(x.w.child_admin)
    )
    assert response.status_code == 204, response.text


async def _restore(client: AsyncClient, x: WritesWorld) -> None:
    response = await client.patch(
        f"/v1/projects/{x.w.p_grand.id}",
        json={"archived": False},
        headers=bearer(x.w.super_admin),
    )
    assert response.status_code == 200, response.text
    assert response.json()["archived_at"] is None


async def _enforcement(client: AsyncClient, x: WritesWorld) -> str:
    from services.security_check_policy import resolve_check_policy

    async with factory_of(client)() as session:
        policy = await resolve_check_policy(session, x.w.p_grand.id, OBSERVED)
    return str(policy.enforcement_mode)


@pytest.mark.parametrize("how", ("declaration", "designation"))
@pytest.mark.parametrize("scope", ("group", "organization"))
async def test_archiving_a_project_does_not_take_its_exemption_out_of_the_judgment(
    client: AsyncClient, requests_on: None, scope: str, how: str
) -> None:
    """Exempted directly, archived, the gate made to block, restored: the
    block waits for a second person, who is told which project and that it is
    archived, and the restored project is not exempt from a block nobody
    approved."""
    x = await seed_writes_world(client)
    await _exempt(client, x, how)
    await _archive(client, x)
    user, url = (
        (x.w.child_admin, _group_gate(x.w.child, OBSERVED))
        if scope == "group"
        else (x.w.super_admin, _org_gate(x.w.org, OBSERVED))
    )
    asked = await client.put(url, json={"enforcement_mode": "block"}, headers=bearer(user))
    assert asked.status_code == 202, asked.text
    body = asked.json()
    named = [item for item in body["loosened"] if item.get("project_id")]
    assert named == [
        {
            "group_id": str(x.w.grand.id),
            "project_id": str(x.w.p_grand.id),
            "project_archived": True,
            "field": "enforcement_mode",
            "before": "observe",
            "after": "block",
            "hidden": False,
        }
    ]
    # ``child`` holds p_grand (archived) alone; the organization holds two more.
    assert body["affected_project_count"] == (1 if scope == "group" else 3)
    assert body["loosened_project_count"] == 1
    [request] = await _requests_of(client, x)
    assert [
        (item["project_id"], item["project_archived"]) for item in request.payload["loosened"]
    ] == [(str(x.w.p_grand.id), True)]

    await _restore(client, x)
    assert await _enforcement(client, x) == "observe"
    if scope == "group":
        # Restoring changes nothing the request was judged on: it still applies.
        approved = await decide(client, x.w.child_admin2, body["change_request_id"])
        assert approved.status_code == 200, approved.text
        assert await _enforcement(client, x) == "block"


async def test_an_approved_exemption_of_an_archived_project_does_not_count(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client)
    await _approved_declaration_then_observe(client, x)
    await _archive(client, x)
    again = await client.put(
        _group_gate(x.w.child, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.child_admin),
    )
    assert again.status_code == 200, again.text
    assert again.json()["classification"] == "other"


async def test_a_move_preview_names_an_archived_project(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client, mode="off")
    await _exempt(client, x, "declaration")
    await _archive(client, x)
    put = await client.put(
        _group_gate(x.w.sibling, OBSERVED),
        json={"enforcement_mode": "block"},
        headers=bearer(x.w.sibling_admin),
    )
    assert put.status_code == 200, put.text
    preview = await client.get(
        f"/v1/admin/teams/{x.w.grand.id}/reparent-preview",
        params={"new_parent_id": str(x.w.sibling.id)},
        headers=bearer(x.w.super_admin),
    )
    assert preview.status_code == 200, preview.text
    assert preview.json()["loosened_project_ids"] == [str(x.w.p_grand.id)]


async def test_the_appliers_record_the_request_they_carry_out(
    client: AsyncClient, requests_on: None
) -> None:
    from models import ProjectSecurityCheckBaselineKey, ProjectSecurityCheckSetting

    x = await seed_writes_world(client)
    declared = await declare(client, x.w.child_admin, x.w.p_grand, BLOCKED, True)
    assert declared.status_code == 202, declared.text
    decided = await decide(client, x.w.child_admin2, declared.json()["change_request_id"])
    assert decided.status_code == 200, decided.text
    designated = await designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)
    assert designated.status_code == 202, designated.text
    decided = await decide(client, x.w.child_admin2, designated.json()["change_request_id"])
    assert decided.status_code == 200, decided.text
    async with factory_of(client)() as session:
        setting = await session.get(ProjectSecurityCheckSetting, (x.w.p_grand.id, BLOCKED))
        link = (
            await session.execute(
                select(ProjectSecurityCheckBaselineKey.change_request_id).where(
                    ProjectSecurityCheckBaselineKey.project_id == x.w.p_grand.id
                )
            )
        ).scalar_one()
    assert setting is not None
    assert str(setting.change_request_id) == declared.json()["change_request_id"]
    assert str(link) == designated.json()["change_request_id"]


# ---------------------------------------------------------------------------
# 3. Archived while waiting for the organization row
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ("off", "loosening_only"))
async def test_a_designation_refuses_a_project_archived_while_it_waited(
    client: AsyncClient, requests_on: None, mode: str
) -> None:
    x = await seed_writes_world(client, mode=mode)
    holder = factory_of(client)()
    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == x.w.org.id).with_for_update()
        )
        write = asyncio.ensure_future(
            designate(client, x.w.child_admin, x.w.p_grand, BLOCKED, x.key1)
        )
        await _until_a_waiter(client)
        async with factory_of(client)() as session:
            await session.execute(
                update(Project)
                .where(Project.id == x.w.p_grand.id)
                .values(archived_at=text("now()"))
            )
            await session.commit()
        await holder.rollback()
        response: Response = await write
    finally:
        await holder.close()
    assert response.status_code == 409, response.text
    assert await designations(client, x.w.p_grand.id, BLOCKED) == []
    assert await _requests_of(client, x) == []


# ---------------------------------------------------------------------------
# 6. Group delete takes the organization row first
# ---------------------------------------------------------------------------


async def test_a_group_delete_waits_for_the_organization_before_locking_the_group(
    client: AsyncClient, requests_on: None
) -> None:
    x = await seed_writes_world(client, mode="off")
    holder = factory_of(client)()
    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == x.w.org.id).with_for_update()
        )
        deleting = asyncio.ensure_future(
            client.delete(f"/v1/admin/teams/{x.w.empty.id}", headers=bearer(x.w.super_admin))
        )
        await _until_a_waiter(client)
        # The delete waits on the organization, so the group row is free.
        async with factory_of(client)() as session:
            free = await session.execute(
                select(Team.id).where(Team.id == x.w.empty.id).with_for_update(nowait=True)
            )
            assert free.scalar_one() == x.w.empty.id
            await session.rollback()
        await holder.rollback()
        response = await deleting
    finally:
        await holder.close()
    assert response.status_code == 204, response.text
