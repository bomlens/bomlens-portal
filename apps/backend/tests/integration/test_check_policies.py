# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Per-gate check policy writes on real Postgres (stage 4, unit 4-05a).

What is pinned here:

* The switch: with ``CHECK_POLICIES_WRITE_ENABLED`` off every route answers
  as a path that does not exist and leaves the OpenAPI document.
* Loosening is judged on the effective policy of every group the write
  reaches, per field: a deep subtree, a group with no project yet, the
  cascade off, and an organization row going below the built-in default.
* By ``policy_change_approval``: tightening applies at once, loosening opens
  a change request that applies only after another administrator approves;
  ``off`` applies everything; ``all`` requests everything; with change
  requests switched off a write that needs one is refused.
* The revision: every applied write raises it once; a direct write between a
  request and its approval makes the approval refuse; a group move raises it.
* Organization settings: lowering ``policy_change_approval`` and turning
  ``gate_policy_floor`` off are requests another super admin decides.
* A lifecycle (rule 5): create, loosen through a request, approve, tighten,
  delete through a request.
* The 4-03 hand-offs: decisions and withdrawals are rate limited.

The 404, 403, 409 order is in ``test_existence_hide_state_matrix.py``.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, func, select, text, update

from core.security import create_access_token
from models import AuditLog, Organization, Project, Team, User
from models.auth import POLICY_CHANGE_APPROVAL_VALUES
from models.change_request import ChangeRequest
from services import check_policy_service as cps
from services import stated_gate
from services.policy_strictness import STRICTNESS
from tests._check_policies import (
    PolicyWorld,
    principal,
    put_row,
    revision,
    seed_policy_world,
    set_mode,
    stored_row,
)
from tests._db_required import migrate_to_head
from tests._helpers import make_organization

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
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")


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


async def _world(client: AsyncClient, mode: str = "loosening_only") -> PolicyWorld:
    async with _factory(client)() as session:
        world = await seed_policy_world(session)
        await set_mode(session, world.org.id, mode)
        return world


async def _put_row(client: AsyncClient, world: PolicyWorld, group: Any, check_type: str, **v):
    async with _factory(client)() as session:
        await put_row(session, world.org.id, group.id if group else None, check_type, **v)


async def _row(client: AsyncClient, org_id: uuid.UUID, group: Any, check_type: str):
    async with _factory(client)() as session:
        return await stored_row(session, org_id, group.id if group else None, check_type)


async def _revision(client: AsyncClient, org_id: uuid.UUID) -> int:
    async with _factory(client)() as session:
        return await revision(session, org_id)


def _group_path(group: Any, check_type: str) -> str:
    return f"/v1/check-policies/groups/{group.id}/gates/{check_type}"


def _org_path(org: Any, check_type: str) -> str:
    return f"/v1/check-policies/organizations/{org.id}/gates/{check_type}"


async def _decide(client: AsyncClient, user: User, request_id: Any, approve: bool = True):
    return await client.post(
        f"/v1/change-requests/{request_id}/decision",
        json={"approve": approve},
        headers=_bearer(user),
    )


def _loosened_groups(body: dict[str, Any], field: str | None = None) -> set[str | None]:
    return {
        item["group_id"] for item in body["loosened"] if field is None or item["field"] == field
    }


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


async def test_switched_off_every_route_answers_as_an_unknown_path(
    client: AsyncClient, app, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "false")
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    world = await _world(client)
    unknown = await client.get("/v1/check-policies-nope", headers=_bearer(world.child_admin))
    assert unknown.status_code == 404
    calls = [
        ("GET", f"/v1/check-policies/groups/{world.child.id}", None),
        ("GET", f"/v1/check-policies/projects/{world.p_grand.id}", None),
        ("GET", f"/v1/check-policies/organizations/{world.org.id}", None),
        ("PUT", _group_path(world.child, "sast"), {"enforcement_mode": "block"}),
        ("DELETE", _group_path(world.child, "sast"), None),
        ("PATCH", _group_path(world.child, "sast"), None),
        ("PUT", _org_path(world.org, "sast"), {"enforcement_mode": "block"}),
        (
            "PUT",
            f"/v1/check-policies/organizations/{world.org.id}/settings",
            {"gate_policy_floor": True},
        ),
    ]
    for method, path, body in calls:
        response = await client.request(method, path, json=body, headers=_bearer(world.super_admin))
        assert response.status_code == 404, (method, path)
        assert response.headers["content-type"] == PROBLEM_JSON
        assert response.json() == {**unknown.json(), "instance": path}, (method, path)
    assert await _row(client, world.org.id, world.child, "sast") is None
    app.openapi_schema = None
    paths = app.openapi()["paths"]
    assert not [p for p in paths if p.startswith("/v1/check-policies")]

    monkeypatch.delenv("CHECK_POLICIES_WRITE_ENABLED", raising=False)
    paths = app.openapi()["paths"]
    assert "/v1/check-policies/groups/{group_id}/gates/{check_type}" in paths
    response = await client.get(
        f"/v1/check-policies/groups/{world.child.id}", headers=_bearer(world.child_admin)
    )
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# Tightening applies, loosening asks
# ---------------------------------------------------------------------------


async def test_a_write_that_changes_no_value_leaves_the_revision(
    client: AsyncClient, enabled: None
) -> None:
    """Saving a policy as it is must not refuse the approvals waiting on the
    revision, and the answer keeps its shape."""
    world = await _world(client)
    path, headers = _group_path(world.child, "sast"), _bearer(world.child_admin)
    block = {"enforcement_mode": "block"}
    first = (await client.put(path, json=block, headers=headers)).json()
    held = await client.put(path, json={"enforcement_mode": "observe"}, headers=headers)
    assert held.status_code == 202, held.text
    before = await _revision(client, world.org.id)

    again = await client.put(path, json=block, headers=headers)
    assert (again.status_code, again.json()) == (200, first)
    # A row that only inherits says what no row says, made or removed.
    other = _group_path(world.child, "secret_detection")
    made = await client.put(other, json={}, headers=headers)
    assert (made.status_code, made.json()["policy_revision"]) == (200, before)
    assert await _row(client, world.org.id, world.child, "secret_detection") is not None
    gone = await client.delete(other, headers=headers)
    assert (gone.status_code, gone.json()["policy_revision"]) == (200, before)
    assert await _row(client, world.org.id, world.child, "secret_detection") is None
    async with _factory(client)() as session:
        audited = (
            await session.execute(
                select(AuditLog.action).where(
                    AuditLog.target_table == "security_check_policies",
                    AuditLog.target_id == made.json()["policy"]["id"],
                )
            )
        ).scalars()
        assert sorted(audited) == ["create", "delete"]

    # The waiting request was worked out against a policy that still stands.
    assert await _revision(client, world.org.id) == before
    approved = await _decide(client, world.super_admin, held.json()["change_request_id"])
    assert (approved.status_code, approved.json()["state"]) == (200, "applied"), approved.text


async def test_tightening_applies_at_once_and_raises_the_revision_once(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    before = await _revision(client, world.org.id)
    response = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "block", "block_severity": "high"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["outcome"] == "applied"
    assert body["classification"] == "other"
    assert body["change_request_id"] is None
    assert body["policy"]["enforcement_mode"] == "block"
    assert body["policy_revision"] == before + 1
    assert body["affected_project_count"] == 1  # p_grand; child and empty hold none
    assert await _revision(client, world.org.id) == before + 1
    assert await _row(client, world.org.id, world.child, "sast") == {
        "block_severity": "high",
        "enforcement_mode": "block",
        "missing_run_mode": None,
    }
    async with _factory(client)() as session:
        audit = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "security_check_policies",
                    AuditLog.target_id == body["policy"]["id"],
                )
            )
        ).scalar_one()
        requests = (
            await session.execute(
                select(ChangeRequest).where(ChangeRequest.organization_id == world.org.id)
            )
        ).all()
    assert audit.action == "create" or audit.action == "insert"
    assert audit.group_id == world.child.id
    assert requests == []


#: Per field: the strict value a group row holds, the looser value written,
#: and the organization floor that leaves room for the looser value to show.
_FIELD_CASES = {
    "block_severity": ("low", "high", {}),
    "enforcement_mode": ("block", "warn", {}),
    "missing_run_mode": ("failed", "pending", {"missing_run_mode": "pending"}),
}


@pytest.mark.parametrize("field", sorted(_FIELD_CASES))
async def test_loosening_a_field_opens_a_request_for_the_whole_subtree(
    client: AsyncClient, enabled: None, field: str
) -> None:
    """Each field on its own; the subtree under the written group (a grandchild
    and a group with no project yet), and nothing outside it."""
    strict, looser, org_row = _FIELD_CASES[field]
    world = await _world(client)
    if org_row:
        await _put_row(client, world, None, "sast", **org_row)
    await _put_row(client, world, world.child, "sast", **{field: strict})
    # Move the revision off its starting value, so the one recorded on the
    # request is shown to be the one read, not a constant.
    moved = await client.put(
        _group_path(world.child, "dast"),
        json={"enforcement_mode": "block"},
        headers=_bearer(world.child_admin),
    )
    assert moved.status_code == 200
    before = await _revision(client, world.org.id)
    assert before > 0
    response = await client.put(
        _group_path(world.child, "sast"),
        json={field: looser, "justification": "pilot"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["outcome"] == "requested"
    assert body["classification"] == "loosening"
    assert _loosened_groups(body) == {str(world.child.id), str(world.grand.id), str(world.empty.id)}
    assert _loosened_groups(body, field) == _loosened_groups(body)
    assert body["loosened_count"] == 3
    assert body["affected_project_count"] == 1
    assert body["loosened_project_count"] == 1
    # Nothing applied, the revision did not move, and the request records the
    # revision the judgment was made against.
    assert await _row(client, world.org.id, world.child, "sast") == {
        "block_severity": None,
        "enforcement_mode": None,
        "missing_run_mode": None,
    } | {field: strict}
    assert await _revision(client, world.org.id) == before
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, uuid.UUID(body["change_request_id"]))
    assert request is not None
    assert request.target_kind == "check_policy"
    assert request.target_id == world.child.id and request.group_id == world.child.id
    assert request.target_key == "sast"
    assert request.base_revision == before
    assert request.classification == "loosening"
    assert request.justification == "pilot"
    assert request.payload["values"][field] == looser


async def test_a_loosening_that_reaches_no_project_still_asks(
    client: AsyncClient, enabled: None
) -> None:
    """The empty group: a project created there later would inherit it."""
    world = await _world(client)
    await _put_row(client, world, world.empty, "iac", enforcement_mode="block")
    response = await client.put(
        _group_path(world.empty, "iac"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert _loosened_groups(body) == {str(world.empty.id)}
    assert body["affected_project_count"] == 0
    assert body["loosened_project_count"] == 0


async def test_a_value_the_floor_overrides_is_not_a_loosening(
    client: AsyncClient, enabled: None
) -> None:
    """SCA blocks at critical by default: a group writing observe changes
    nothing a project resolves to, so it applies (and stays floored)."""
    world = await _world(client)
    response = await client.put(
        _group_path(world.child, "sca"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 200, response.text
    assert response.json()["classification"] == "other"
    view = await client.get(
        f"/v1/check-policies/projects/{world.p_grand.id}", headers=_bearer(world.viewer)
    )
    sca = next(p for p in view.json()["policies"] if p["check_type"] == "sca")
    assert sca["enforcement_mode"] == "block"
    assert sca["sources"]["enforcement_mode"] == {
        "origin": "default",
        "group_id": None,
        "floored_group_id": str(world.child.id),
    }


async def test_with_the_cascade_off_a_group_row_reaches_that_group_only(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    response = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert _loosened_groups(body) == {str(world.child.id)}
    assert body["affected_project_count"] == 0
    # A row on the root does not reach the grandchild either.
    await _put_row(client, world, world.root, "dast", enforcement_mode="block")
    response = await client.put(
        _group_path(world.root, "dast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.root_admin),
    )
    assert response.status_code == 202, response.text
    assert _loosened_groups(response.json()) == {str(world.root.id)}
    assert response.json()["affected_project_count"] == 1  # p_root only


async def test_a_loosening_applies_only_after_another_administrator_approves(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    response = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    request_id = response.json()["change_request_id"]
    before = await _revision(client, world.org.id)
    own = await _decide(client, world.child_admin, request_id)
    assert own.status_code == 403 and own.json()["reason"] == "self_decision"
    assert (await _decide(client, world.developer, request_id)).status_code == 403
    assert (await _decide(client, world.sibling_admin, request_id)).status_code == 404
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"
    approved = await _decide(client, world.child_admin2, request_id)
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "applied"
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "observe"
    assert await _revision(client, world.org.id) == before + 1
    async with _factory(client)() as session:
        audit = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.target_table == "security_check_policies",
                        AuditLog.group_id == world.child.id,
                        AuditLog.actor_user_id == world.child_admin2.id,
                    )
                )
            )
            .scalars()
            .all()
        )
    assert [row.diff.get("enforcement_mode") for row in audit] == ["observe"]


async def test_an_ancestor_administrator_writes_and_decides(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.grand, "sast", enforcement_mode="block")
    response = await client.put(
        _group_path(world.grand, "sast"),
        json={"enforcement_mode": "warn"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 202
    assert (
        await _decide(client, world.root_admin, response.json()["change_request_id"])
    ).status_code == 200
    assert (await _row(client, world.org.id, world.grand, "sast"))["enforcement_mode"] == "warn"


async def test_a_direct_write_between_request_and_approval_refuses_the_approval(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    request_id = requested.json()["change_request_id"]
    tightened = await client.put(
        _group_path(world.child, "iac"),
        json={"enforcement_mode": "block"},
        headers=_bearer(world.child_admin2),
    )
    assert tightened.status_code == 200
    refused = await _decide(client, world.child_admin2, request_id)
    assert refused.status_code == 409
    assert refused.json()["reason"] == "revision_conflict"
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"


async def test_a_group_move_refuses_a_request_judged_against_the_old_tree(
    client: AsyncClient, enabled: None
) -> None:
    """4-03 hand-off: a reparent changes what the subtree resolves to, so it
    raises the revision."""
    from services import group_service

    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    before = await _revision(client, world.org.id)
    async with _factory(client)() as session:
        actor = await principal(session, world.super_admin)
        await group_service.reparent(
            session, actor=actor, group_id=world.grand.id, new_parent_id=world.sibling.id
        )
    assert await _revision(client, world.org.id) == before + 1
    refused = await _decide(client, world.child_admin2, requested.json()["change_request_id"])
    assert refused.status_code == 409 and refused.json()["reason"] == "revision_conflict"


# ---------------------------------------------------------------------------
# The organization row
# ---------------------------------------------------------------------------


async def test_an_organization_row_below_the_built_in_default_is_a_loosening(
    client: AsyncClient, enabled: None
) -> None:
    """Even in an organization without a single group: the floor itself goes
    down (4-04 docstring)."""
    world = await _world(client)
    async with _factory(client)() as session:
        bare = await make_organization(session)
        await set_mode(session, bare.id, "loosening_only")
    response = await client.put(
        _org_path(bare, "sca"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.super_admin),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["loosened"] == [
        {
            "group_id": None,
            "field": "enforcement_mode",
            "before": "block",
            "after": "observe",
            "hidden": False,
        }
    ]
    assert await _row(client, bare.id, None, "sca") is None
    own = await _decide(client, world.super_admin, body["change_request_id"])
    assert own.status_code == 403
    # Organization-wide: not a group administrator's to decide or see.
    assert (await _decide(client, world.child_admin, body["change_request_id"])).status_code == 404
    approved = await _decide(client, world.super_admin2, body["change_request_id"])
    assert approved.status_code == 200, approved.text
    assert (await _row(client, bare.id, None, "sca"))["enforcement_mode"] == "observe"


async def test_an_organization_row_that_tightens_applies(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    response = await client.put(
        _org_path(world.org, "sast"),
        json={"enforcement_mode": "warn"},
        headers=_bearer(world.super_admin),
    )
    assert response.status_code == 200, response.text
    assert response.json()["affected_project_count"] == 3
    view = await client.get(
        f"/v1/check-policies/organizations/{world.org.id}", headers=_bearer(world.viewer)
    )
    assert view.status_code == 200
    floors = {f["check_type"]: f for f in view.json()["floors"]}
    assert floors["sast"]["enforcement_mode"] == "warn"
    assert floors["sca"]["enforcement_mode"] == "block"
    # A group admin does not write the organization row.
    refused = await client.put(
        _org_path(world.org, "sast"),
        json={"enforcement_mode": "block"},
        headers=_bearer(world.root_admin),
    )
    assert refused.status_code == 403 and refused.json()["reason"] == "not_super_admin"


# ---------------------------------------------------------------------------
# By setting
# ---------------------------------------------------------------------------


async def test_off_applies_a_loosening_at_once(client: AsyncClient, enabled: None) -> None:
    world = await _world(client, mode="off")
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    response = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 200, response.text
    assert response.json()["classification"] == "loosening"
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "observe"


async def test_all_turns_a_tightening_into_a_request(client: AsyncClient, enabled: None) -> None:
    world = await _world(client, mode="all")
    response = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "block"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 202, response.text
    assert response.json()["classification"] == "other"
    assert await _row(client, world.org.id, world.child, "sast") is None


async def test_a_write_that_needs_a_request_is_refused_while_requests_are_off(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    before = await _revision(client, world.org.id)
    response = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert response.status_code == 409
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json()["reason"] == "change_requests_disabled"
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"
    assert await _revision(client, world.org.id) == before
    # A tightening still applies.
    tightened = await client.put(
        _group_path(world.child, "iac"),
        json={"enforcement_mode": "block"},
        headers=_bearer(world.child_admin),
    )
    assert tightened.status_code == 200


# ---------------------------------------------------------------------------
# Organization settings
# ---------------------------------------------------------------------------


async def test_lowering_the_approval_setting_waits_for_another_super_admin(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client, mode="off")
    path = f"/v1/check-policies/organizations/{world.org.id}/settings"
    raised = await client.put(
        path, json={"policy_change_approval": "loosening_only"}, headers=_bearer(world.super_admin)
    )
    assert raised.status_code == 200, raised.text
    assert raised.json()["settings"] == {
        "policy_change_approval": "loosening_only",
        "gate_policy_floor": False,
        "gate_reflects_exceptions": True,
        "gate_reflects_exceptions_in_force": True,
        "gate_reflects_exceptions_decided_by": "organization",
    }
    lowered = await client.put(
        path, json={"policy_change_approval": "off"}, headers=_bearer(world.super_admin)
    )
    assert lowered.status_code == 202, lowered.text
    body = lowered.json()
    assert body["loosened"] == [
        {
            "group_id": None,
            "field": "policy_change_approval",
            "before": "loosening_only",
            "after": "off",
            "hidden": False,
        }
    ]
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, uuid.UUID(body["change_request_id"]))
        assert request is not None
        assert (request.target_kind, request.group_id) == ("org_setting", None)
        assert request.target_id == world.org.id
    assert (await _decide(client, world.super_admin, body["change_request_id"])).status_code == 403
    approved = await _decide(client, world.super_admin2, body["change_request_id"])
    assert approved.status_code == 200, approved.text
    async with _factory(client)() as session:
        org = await session.get(Organization, world.org.id)
        assert org is not None and org.policy_change_approval == "off"
    # Group admins neither write nor see the settings write.
    refused = await client.put(
        path, json={"gate_policy_floor": True}, headers=_bearer(world.root_admin)
    )
    assert refused.status_code == 403


async def test_turning_the_floor_off_is_a_request_and_turning_it_on_is_not(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    path = f"/v1/check-policies/organizations/{world.org.id}/settings"
    on = await client.put(
        path, json={"gate_policy_floor": True}, headers=_bearer(world.super_admin)
    )
    assert on.status_code == 200 and on.json()["settings"]["gate_policy_floor"] is True
    off = await client.put(
        path, json={"gate_policy_floor": False}, headers=_bearer(world.super_admin)
    )
    assert off.status_code == 202, off.text
    assert off.json()["classification"] == "loosening"
    async with _factory(client)() as session:
        org = await session.get(Organization, world.org.id)
        assert org is not None and org.gate_policy_floor is True
    empty = await client.put(path, json={}, headers=_bearer(world.super_admin))
    assert empty.status_code == 422


async def test_the_gate_reading_exceptions_is_a_request_and_not_reading_them_is_not(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    path = f"/v1/check-policies/organizations/{world.org.id}/settings"

    async def stored() -> bool:
        async with _factory(client)() as session:
            org = await session.get(Organization, world.org.id)
            assert org is not None
            return bool(org.gate_reflects_exceptions)

    assert await stored() is True
    off = await client.put(
        path, json={"gate_reflects_exceptions": False}, headers=_bearer(world.super_admin)
    )
    assert (off.status_code, off.json()["classification"]) == (200, "other"), off.text
    assert await stored() is False
    on = await client.put(
        path, json={"gate_reflects_exceptions": True}, headers=_bearer(world.super_admin)
    )
    assert (on.status_code, on.json()["classification"]) == (202, "loosening"), on.text
    assert await stored() is False
    request_id = on.json()["change_request_id"]
    assert (await _decide(client, world.super_admin, request_id)).status_code == 403
    assert await stored() is False
    approved = await _decide(client, world.super_admin2, request_id)
    assert approved.status_code == 200, approved.text
    assert await stored() is True
    refused = await client.put(
        path, json={"gate_reflects_exceptions": False}, headers=_bearer(world.root_admin)
    )
    assert refused.status_code == 403
    assert await stored() is True


async def test_a_change_of_the_exceptions_setting_is_audited(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    path = f"/v1/check-policies/organizations/{world.org.id}/settings"
    off = await client.put(
        path, json={"gate_reflects_exceptions": False}, headers=_bearer(world.super_admin)
    )
    assert off.status_code == 200, off.text
    async with _factory(client)() as session:
        rows = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "organizations",
                    AuditLog.target_id == str(world.org.id),
                    AuditLog.actor_user_id == world.super_admin.id,
                )
            )
        ).scalars()
        changes = [row.diff["gate_reflects_exceptions"] for row in rows if row.diff
                   and "gate_reflects_exceptions" in row.diff]  # fmt: skip
    assert len(changes) == 1, changes


@pytest.mark.parametrize("value", ["", "true", "false"])
async def test_the_settings_say_what_is_in_force_and_who_decides(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", value)
    world = await _world(client)
    path = f"/v1/check-policies/organizations/{world.org.id}"
    off = await client.put(
        f"{path}/settings", json={"gate_reflects_exceptions": False},
        headers=_bearer(world.super_admin),
    )  # fmt: skip
    read = await client.get(path, headers=_bearer(world.super_admin))
    in_force, by = value == "true", "deployment" if value else "organization"
    for settings in (off.json()["settings"], read.json()["settings"]):
        assert settings["gate_reflects_exceptions"] is False
        assert settings["gate_reflects_exceptions_in_force"] is in_force
        assert settings["gate_reflects_exceptions_decided_by"] == by
    assert "gate_passing_project_count" not in off.json()


@pytest.mark.parametrize(
    ("value", "found", "expected"),
    [("", 3, ("all", 3, False)), ("", None, ("all", None, False)), ("false", 3, (0, 0, True))],
)
async def test_a_request_to_read_exceptions_says_how_many_projects_it_reaches(
    client: AsyncClient,
    enabled: None,
    monkeypatch: pytest.MonkeyPatch,
    value: str,
    found: int | None,
    expected: tuple[Any, ...],
) -> None:
    async def passing(session: Any, organization_id: uuid.UUID) -> int | None:
        return found

    monkeypatch.setattr(stated_gate, "projects_exceptions_would_pass", passing)
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", value)
    world = await _world(client)
    path = f"/v1/check-policies/organizations/{world.org.id}/settings"
    await client.put(
        path, json={"gate_reflects_exceptions": False}, headers=_bearer(world.super_admin)
    )
    on = await client.put(
        path, json={"gate_reflects_exceptions": True}, headers=_bearer(world.super_admin)
    )
    assert on.status_code == 202, on.text
    async with _factory(client)() as session:
        projects = (
            await session.execute(
                select(func.count()).select_from(Project).join(Team, Team.id == Project.team_id)
                .where(Team.organization_id == world.org.id)
            )
        ).scalar_one()  # fmt: skip
        request = await session.get(ChangeRequest, uuid.UUID(on.json()["change_request_id"]))
        assert request is not None
    assert projects > 1
    loosened, passes, hidden = expected
    for said in (on.json(), request.payload):
        assert said["affected_project_count"] == projects
        assert said["loosened_project_count"] == (projects if loosened == "all" else loosened)
        assert "gate_passing_project_count" in said
        assert said["gate_passing_project_count"] == passes
        assert [item["hidden"] for item in said["loosened"]] == [hidden]


@pytest.mark.parametrize("wanted", [True, False])
@pytest.mark.parametrize(("then", "now"), [("true", ""), ("false", ""), ("", "false")])
async def test_an_exceptions_request_applies_only_under_the_value_it_was_judged_with(
    client: AsyncClient,
    enabled: None,
    monkeypatch: pytest.MonkeyPatch,
    then: str,
    now: str,
    wanted: bool,
) -> None:
    world = await _world(client)
    async with _factory(client)() as session:
        await session.execute(
            update(Organization)
            .where(Organization.id == world.org.id)
            .values(gate_reflects_exceptions=not wanted, policy_change_approval="all")
        )
        await session.commit()
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", then)
    asked = await client.put(
        f"/v1/check-policies/organizations/{world.org.id}/settings",
        json={"gate_reflects_exceptions": wanted},
        headers=_bearer(world.super_admin),
    )
    assert asked.status_code == 202, asked.text
    request_id = asked.json()["change_request_id"]

    async def stored() -> bool:
        async with _factory(client)() as session:
            organization = await session.get(Organization, world.org.id)
            assert organization is not None
            return bool(organization.gate_reflects_exceptions)

    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", now)
    refused = await _decide(client, world.super_admin2, request_id)
    assert refused.status_code == 409, refused.text
    assert "GATE_FIELD_REFLECTS_EXCEPTIONS" in refused.json()["detail"]
    assert await stored() is not wanted
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", then)

    async def remember(judged: Any) -> None:
        async with _factory(client)() as session:
            request = await session.get(ChangeRequest, uuid.UUID(request_id))
            assert request is not None
            kept = {k: v for k, v in request.payload.items() if k != "judged_with"}
            request.payload = kept if judged is None else {**kept, "judged_with": judged}
            await session.commit()

    in_force = {"": None, "true": True, "false": False}[then]
    await remember(None)
    assert (await _decide(client, world.super_admin2, request_id)).status_code == 409
    await remember({"gate_reflects_exceptions_for_all": in_force})
    assert (await _decide(client, world.super_admin2, request_id)).status_code == 200
    assert await stored() is wanted


async def test_the_projects_are_counted_after_the_role_check_and_before_the_lock(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(client)
    path = f"/v1/check-policies/organizations/{world.org.id}/settings"
    counted: list[uuid.UUID] = []

    async def passing(session: Any, organization_id: uuid.UUID) -> int | None:
        counted.append(organization_id)
        async with _factory(client)() as other:
            # Free: another write would not wait.
            await other.execute(
                select(Organization)
                .where(Organization.id == organization_id)
                .with_for_update(nowait=True)
            )
        return 2

    monkeypatch.setattr(stated_gate, "projects_exceptions_would_pass", passing)
    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", "")
    admin, on = _bearer(world.super_admin), {"gate_reflects_exceptions": True}
    # On already: nothing to count.
    assert (await client.put(path, json=on, headers=admin)).status_code == 200
    off = await client.put(path, json={"gate_reflects_exceptions": False}, headers=admin)
    assert off.status_code == 200, off.text
    refused = await client.put(path, json=on, headers=_bearer(world.child_admin))
    assert refused.status_code == 403, refused.text
    assert counted == []
    asked = await client.put(path, json=on, headers=admin)
    assert (asked.status_code, counted) == (202, [world.org.id])
    assert asked.json()["gate_passing_project_count"] == 2


# ---------------------------------------------------------------------------
# Reads and deletes
# ---------------------------------------------------------------------------


async def test_reads_hide_what_the_caller_cannot_see(client: AsyncClient, enabled: None) -> None:
    world = await _world(client)
    for path in (
        f"/v1/check-policies/groups/{world.child.id}",
        f"/v1/check-policies/projects/{world.p_grand.id}",
        f"/v1/check-policies/organizations/{world.org.id}",
        f"/v1/check-policies/groups/{uuid.uuid4()}",
    ):
        response = await client.get(path, headers=_bearer(world.outsider))
        assert response.status_code == 404, path
    group = await client.get(
        f"/v1/check-policies/groups/{world.grand.id}", headers=_bearer(world.viewer)
    )
    assert group.status_code == 200
    assert group.json()["chain"] == [str(world.grand.id), str(world.child.id), str(world.root.id)]


async def test_deleting_a_row_that_is_not_there_is_404_after_the_permission_check(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    refused = await client.delete(_group_path(world.child, "sast"), headers=_bearer(world.viewer))
    assert refused.status_code == 403
    missing = await client.delete(
        _group_path(world.child, "sast"), headers=_bearer(world.child_admin)
    )
    assert missing.status_code == 404 and missing.json()["reason"] == "not_set"


async def test_lifecycle_create_loosen_approve_tighten_delete(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)
    start = await _revision(client, world.org.id)
    path = _group_path(world.child, "secret_detection")
    created = await client.put(
        path, json={"enforcement_mode": "block"}, headers=_bearer(world.child_admin)
    )
    assert created.status_code == 200
    loosened = await client.put(
        path, json={"enforcement_mode": "warn"}, headers=_bearer(world.child_admin)
    )
    assert loosened.status_code == 202
    second = await client.put(
        path, json={"enforcement_mode": "observe"}, headers=_bearer(world.child_admin)
    )
    assert second.status_code == 409 and second.json()["reason"] == "already_open"
    approved = await _decide(client, world.child_admin2, loosened.json()["change_request_id"])
    assert approved.status_code == 200
    tightened = await client.put(
        path,
        json={"enforcement_mode": "block", "block_severity": "medium"},
        headers=_bearer(world.child_admin2),
    )
    assert tightened.status_code == 200
    deleted = await client.delete(path, headers=_bearer(world.child_admin))
    assert deleted.status_code == 202  # removing a stricter row loosens
    assert await _row(client, world.org.id, world.child, "secret_detection") is not None
    approved = await _decide(client, world.child_admin2, deleted.json()["change_request_id"])
    assert approved.status_code == 200
    assert await _row(client, world.org.id, world.child, "secret_detection") is None
    assert await _revision(client, world.org.id) == start + 4
    again = await client.put(
        path, json={"enforcement_mode": "block"}, headers=_bearer(world.child_admin)
    )
    assert again.status_code == 200


# ---------------------------------------------------------------------------
# Appliers, vocabulary, hand-offs
# ---------------------------------------------------------------------------


async def test_an_applier_refuses_a_payload_it_cannot_read(
    client: AsyncClient, enabled: None
) -> None:
    from services import change_request_service as crs
    from tests._change_requests import current_revision

    world = await _world(client)
    async with _factory(client)() as session:
        actor = await principal(session, world.child_admin)
        row = await crs.create_request(
            session,
            actor,
            organization_id=world.org.id,
            group_id=world.child.id,
            target_kind="check_policy",
            target_id=world.child.id,
            target_key="sast",
            payload={
                "scope": "group",
                "check_type": "sast",
                "operation": "upsert",
                "values": {"enforcement_mode": "never"},
            },
            classification="loosening",
            base_revision=await current_revision(session, world.org.id),
        )
    refused = await _decide(client, world.child_admin2, row.id)
    assert refused.status_code == 409 and refused.json()["reason"] == "apply_unavailable"
    assert await _row(client, world.org.id, world.child, "sast") is None


async def test_the_live_check_equals_the_approval_vocabulary(client: AsyncClient) -> None:
    assert STRICTNESS["policy_change_approval"].loosest_first == POLICY_CHANGE_APPROVAL_VALUES  # type: ignore[union-attr]
    async with _factory(client)() as session:
        definition = (
            await session.execute(
                text(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conname = 'ck_organizations_policy_change_approval'"
                )
            )
        ).scalar_one()
        defaults = (
            await session.execute(
                text(
                    "SELECT column_name, column_default FROM information_schema.columns "
                    "WHERE table_name = 'organizations' AND column_name IN "
                    "('policy_change_approval', 'gate_policy_floor', 'gate_reflects_exceptions')"
                )
            )
        ).all()
    assert tuple(re.findall(r"'([^']*)'", definition)) == POLICY_CHANGE_APPROVAL_VALUES
    assert {name: str(default) for name, default in defaults} == {
        "policy_change_approval": "'loosening_only'::character varying",
        "gate_policy_floor": "false",
        "gate_reflects_exceptions": "true",
    }


def test_decisions_withdrawals_and_writes_share_the_mutation_budget() -> None:
    import main  # noqa: F401 - registers every route's limits
    from core.ratelimit import limiter

    limits: dict[str, Any] = {**limiter._route_limits, **limiter._dynamic_route_limits}
    for name in (
        "api.v1.change_requests.decide_change_request_endpoint",
        "api.v1.change_requests.cancel_change_request_endpoint",
        "api.v1.check_policies.put_group_check_policy_endpoint",
        "api.v1.check_policies.delete_group_check_policy_endpoint",
        "api.v1.check_policies.put_organization_check_policy_endpoint",
        "api.v1.check_policies.delete_organization_check_policy_endpoint",
        "api.v1.check_policies.put_policy_change_settings_endpoint",
    ):
        scopes = [group._LimitGroup__scope for group in limits.get(name, [])]
        assert scopes == ["security_finding_mutation"], name


def test_the_appliers_are_registered() -> None:
    from services import change_request_service as crs

    assert crs.target_handler("check_policy").apply is cps.apply_check_policy_request  # type: ignore[union-attr]
    assert crs.target_handler("org_setting").apply is cps.apply_org_setting_request  # type: ignore[union-attr]


async def test_the_applier_compares_the_revision_itself(client: AsyncClient, enabled: None) -> None:
    """Whoever calls it: an applier handed a request made against an older
    revision refuses and writes nothing."""
    from services import change_request_service as crs

    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    request_id = uuid.UUID(requested.json()["change_request_id"])
    async with _factory(client)() as session:
        await session.execute(
            text("UPDATE organizations SET policy_revision = policy_revision + 1 WHERE id = :id"),
            {"id": world.org.id},
        )
        await session.commit()
        request = await session.get(ChangeRequest, request_id)
        assert request is not None
        actor = await principal(session, world.child_admin2)
        with pytest.raises(crs.ChangeRequestRevisionConflict):
            await cps.apply_check_policy_request(session, actor, request)
        await session.rollback()
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"


async def _lock_waiters(client: AsyncClient) -> int:
    async with _factory(client)() as session:
        count: int = (
            await session.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
        ).scalar_one()
        return count


async def _until_waiters(client: AsyncClient, expected: int) -> None:
    for _ in range(200):
        if await _lock_waiters(client) >= expected:
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"never saw {expected} lock waiter(s)")


async def test_a_write_and_a_decision_on_one_target_do_not_deadlock(
    client: AsyncClient, enabled: None
) -> None:
    """Both take the organization row before the request row. A third session
    holds the organization; the write queues on it first, then the decision.
    Had the decision locked the request first, the write (holding the
    organization next) would wait on the request the decision holds while the
    decision waits on the organization: a deadlock, answered 503. Now the write
    meets the pending request (409) and the decision applies (200)."""
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    request_id = requested.json()["change_request_id"]
    holder = _factory(client)()
    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == world.org.id).with_for_update()
        )
        write = asyncio.ensure_future(
            client.put(
                _group_path(world.child, "sast"),
                json={"enforcement_mode": "warn"},
                headers=_bearer(world.child_admin),
            )
        )
        await _until_waiters(client, 1)
        decide = asyncio.ensure_future(_decide(client, world.child_admin2, request_id))
        await _until_waiters(client, 2)
        await holder.rollback()
        written, decided = await asyncio.gather(write, decide)
    finally:
        await holder.close()
    assert written.status_code == 409, written.text
    assert written.json()["reason"] == "already_open"
    assert decided.status_code == 200, decided.text
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "observe"


# ---------------------------------------------------------------------------
# Authority over every group a change reaches (PR #840 review)
# ---------------------------------------------------------------------------


async def _parent_admins_who_view_the_child(client: AsyncClient, world: PolicyWorld) -> list[User]:
    """Two administrators of the root who are direct viewers of the child: the
    nearest membership answers, so they administer the root and the sibling
    but only view the child and its subtree."""
    from tests._helpers import make_membership, make_user

    people = []
    async with _factory(client)() as session:
        for _ in range(2):
            user = await make_user(session)
            await make_membership(session, user=user, team=world.root, role="group_admin")
            await make_membership(session, user=user, team=world.child, role="viewer")
            people.append(user)
    return people


@pytest.mark.parametrize("path", ["direct", "request", "decision"])
async def test_a_parent_administrator_who_views_a_child_cannot_change_the_child_through_the_parent(
    client: AsyncClient, enabled: None, path: str
) -> None:
    """A root row reaches the child; writing it, asking for it, or approving
    it needs administration of every group whose value changes."""
    world = await _world(client, mode="off" if path == "direct" else "loosening_only")
    await _put_row(client, world, world.root, "sast", enforcement_mode="block")
    first, second = await _parent_admins_who_view_the_child(client, world)
    before = await _revision(client, world.org.id)
    if path == "decision":
        requested = await client.put(
            _group_path(world.root, "sast"),
            json={"enforcement_mode": "observe"},
            headers=_bearer(world.root_admin),
        )
        assert requested.status_code == 202, requested.text
        request_id = requested.json()["change_request_id"]
        refused = await _decide(client, first, request_id)
        assert refused.status_code == 403, refused.text
        assert refused.json()["reason"] == "not_group_admin"
        async with _factory(client)() as session:
            request = await session.get(ChangeRequest, uuid.UUID(request_id))
            assert request is not None and request.state == "pending"
        # Authority comes before the state: on a closed request still 403.
        assert (
            await _decide(client, world.super_admin, request_id, approve=False)
        ).status_code == 200
        closed = await _decide(client, first, request_id)
        assert closed.status_code == 403, closed.text
        assert closed.json()["reason"] == "not_group_admin"
        # An administrator of every group it reaches approves it.
        again = await client.put(
            _group_path(world.root, "sast"),
            json={"enforcement_mode": "observe"},
            headers=_bearer(world.root_admin),
        )
        approved = await _decide(client, world.super_admin, again.json()["change_request_id"])
        assert approved.status_code == 200, approved.text
        return
    refused = await client.put(
        _group_path(world.root, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(first),
    )
    assert refused.status_code == 403, refused.text
    assert refused.json()["reason"] == "not_group_admin"
    assert (await _row(client, world.org.id, world.root, "sast"))["enforcement_mode"] == "block"
    assert await _revision(client, world.org.id) == before
    async with _factory(client)() as session:
        opened = (
            await session.execute(
                select(ChangeRequest.id).where(ChangeRequest.organization_id == world.org.id)
            )
        ).all()
    assert opened == []
    # A write that reaches only groups they administer is theirs.
    allowed = await client.put(
        _group_path(world.sibling, "sast"),
        json={"enforcement_mode": "block"},
        headers=_bearer(second),
    )
    assert allowed.status_code == 200, allowed.text


async def test_a_loosening_the_floor_hides_today_is_still_a_loosening(
    client: AsyncClient, enabled: None
) -> None:
    """SCA blocks by default: a group's own block going to observe, or away,
    changes nothing a project resolves to today, but a later change of the
    floor would bring it into force unapproved."""
    world = await _world(client)
    await _put_row(client, world, world.child, "sca", enforcement_mode="block")
    loosened = await client.put(
        _group_path(world.child, "sca"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert loosened.status_code == 202, loosened.text
    body = loosened.json()
    assert body["classification"] == "loosening"
    hidden = {
        (item["group_id"], item["field"], item["before"], item["after"], item["hidden"])
        for item in body["loosened"]
    }
    assert (str(world.child.id), "enforcement_mode", "block", "observe", True) in hidden
    assert (await _row(client, world.org.id, world.child, "sca"))["enforcement_mode"] == "block"
    await _decide(client, world.child_admin2, body["change_request_id"], approve=False)
    deleted = await client.delete(
        _group_path(world.child, "sca"), headers=_bearer(world.child_admin)
    )
    assert deleted.status_code == 202, deleted.text
    assert any(
        item["hidden"] and item["before"] == "block" and item["after"] is None
        for item in deleted.json()["loosened"]
    )


async def test_the_loosened_groups_are_listed_in_creation_order(client: AsyncClient) -> None:
    """Whatever order the rows are stored in: the list is cut at a limit, so
    its order decides which groups it shows."""
    world = await _world(client)
    await _put_row(client, world, None, "sast", enforcement_mode="block")
    async with _factory(client)() as session:
        # An UPDATE of an indexed column stores the oldest group's row anew,
        # after the others.
        await session.execute(
            update(Team).where(Team.id == world.root.id).values(slug=f"{world.root.slug}-moved")
        )
        await session.commit()
        judgment, _before = await cps.judge_write(
            session,
            organization_id=world.org.id,
            group_id=None,
            check_type="sast",
            values=cps.RowValues(enforcement_mode="observe"),
        )
    listed = [item.group_id for item in judgment.loosened if item.group_id is not None]
    created = [world.root, world.child, world.grand, world.empty, world.sibling]
    assert listed == [group.id for group in created]


async def test_a_request_judged_with_the_cascade_off_does_not_apply_with_it_on(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert requested.status_code == 202, requested.text
    request_id = requested.json()["change_request_id"]
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    refused = await _decide(client, world.child_admin2, request_id)
    assert refused.status_code == 409, refused.text
    assert refused.json()["reason"] == "apply_unavailable"
    assert "cascade" in refused.json()["detail"]
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert request is not None and request.state == "pending"
        assert request.payload["judged_with"] == {"group_cascade_enabled": False}
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    assert (await _decide(client, world.child_admin2, request_id)).status_code == 200


async def test_with_writes_switched_off_an_approval_leaves_the_request_pending(
    client: AsyncClient, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    policy = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    setting = await client.put(
        f"/v1/check-policies/organizations/{world.org.id}/settings",
        json={"policy_change_approval": "off"},
        headers=_bearer(world.super_admin),
    )
    assert policy.status_code == 202 and setting.status_code == 202
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "false")
    for request_id, decider in (
        (policy.json()["change_request_id"], world.child_admin2),
        (setting.json()["change_request_id"], world.super_admin2),
    ):
        refused = await _decide(client, decider, request_id)
        assert refused.status_code == 409, refused.text
        assert refused.json()["reason"] == "apply_unavailable"
        assert "CHECK_POLICIES_WRITE_ENABLED" in refused.json()["detail"]
        async with _factory(client)() as session:
            request = await session.get(ChangeRequest, uuid.UUID(request_id))
            assert request is not None and request.state == "pending"
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"
    async with _factory(client)() as session:
        org = await session.get(Organization, world.org.id)
        assert org is not None and org.policy_change_approval == "loosening_only"
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")
    applied = await _decide(client, world.child_admin2, policy.json()["change_request_id"])
    assert applied.status_code == 200, applied.text


async def test_a_requester_who_lost_authority_leaves_the_request_pending(
    client: AsyncClient, enabled: None
) -> None:
    from models.auth import Membership

    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    request_id = requested.json()["change_request_id"]
    async with _factory(client)() as session:
        await session.execute(
            update(Membership)
            .where(Membership.user_id == world.child_admin.id, Membership.team_id == world.child.id)
            .values(role="viewer")
        )
        await session.commit()
    refused = await _decide(client, world.child_admin2, request_id)
    assert refused.status_code == 409, refused.text
    assert refused.json()["reason"] == "requester_not_authorized"
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert request is not None and request.state == "pending"
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"


# ---------------------------------------------------------------------------
# Re-checked after the organization lock (PR #840 review)
# ---------------------------------------------------------------------------


async def _while_holding_the_organization(
    client: AsyncClient, world: PolicyWorld, call: Any, change: Any
) -> Any:
    """Hold the organization row in a third session, start ``call`` (it queues
    on the row), run ``change(holder)`` in the holding session and commit it,
    then return what ``call`` answered."""
    holder = _factory(client)()
    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == world.org.id).with_for_update()
        )
        pending = asyncio.ensure_future(call())
        await _until_waiters(client, 1)
        await change(holder)
        await holder.commit()
        return await pending
    finally:
        await holder.close()


def _move_grand_to_sibling(world: PolicyWorld):
    from services import group_service

    async def change(holder: Any) -> None:
        actor = await principal(holder, world.super_admin)
        await group_service.reparent(
            holder, actor=actor, group_id=world.grand.id, new_parent_id=world.sibling.id
        )

    return change


def _revoke(world: PolicyWorld, user: User, group: Any):
    from models.auth import Membership

    async def change(holder: Any) -> None:
        await holder.execute(
            delete(Membership).where(Membership.user_id == user.id, Membership.team_id == group.id)
        )

    return change


@pytest.mark.parametrize("path", ["direct", "request"])
async def test_a_group_moved_during_the_wait_is_not_written_by_its_old_administrator(
    client: AsyncClient, enabled: None, path: str
) -> None:
    """The child's administrator reaches the grandchild only through the
    child. Moved under the sibling while the write waits, the grandchild is
    hidden from them: 404, nothing written, no request."""
    world = await _world(client)
    if path == "request":
        await _put_row(client, world, world.grand, "sast", enforcement_mode="block")
    value = "observe" if path == "request" else "block"
    before = await _row(client, world.org.id, world.grand, "sast")

    async def call():
        return await client.put(
            _group_path(world.grand, "sast"),
            json={"enforcement_mode": value},
            headers=_bearer(world.child_admin),
        )

    answered = await _while_holding_the_organization(
        client, world, call, _move_grand_to_sibling(world)
    )
    assert answered.status_code == 404, answered.text
    assert await _row(client, world.org.id, world.grand, "sast") == before
    async with _factory(client)() as session:
        opened = (
            await session.execute(
                select(ChangeRequest.id).where(ChangeRequest.organization_id == world.org.id)
            )
        ).all()
    assert opened == []


async def test_a_membership_revoked_during_the_wait_refuses_the_write(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)

    async def call():
        return await client.put(
            _group_path(world.child, "sast"),
            json={"enforcement_mode": "block"},
            headers=_bearer(world.child_admin),
        )

    answered = await _while_holding_the_organization(
        client, world, call, _revoke(world, world.child_admin, world.child)
    )
    assert answered.status_code == 404, answered.text
    assert await _row(client, world.org.id, world.child, "sast") is None


@pytest.mark.parametrize("change", ["move", "revoke"])
async def test_a_decider_who_lost_the_group_during_the_wait_is_refused(
    client: AsyncClient, enabled: None, change: str
) -> None:
    """Without the re-check the decision would compare the revision (the move
    raises it: 409) or apply (the revocation): it answers 404, as the
    decider's view is now, and the request stays pending."""
    world = await _world(client)
    await _put_row(client, world, world.grand, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.grand, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    assert requested.status_code == 202, requested.text
    request_id = requested.json()["change_request_id"]
    holder_change = (
        _move_grand_to_sibling(world)
        if change == "move"
        else _revoke(world, world.child_admin2, world.child)
    )

    async def call():
        return await _decide(client, world.child_admin2, request_id)

    answered = await _while_holding_the_organization(client, world, call, holder_change)
    assert answered.status_code == 404, answered.text
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, uuid.UUID(request_id))
        assert request is not None and request.state == "pending"
    assert (await _row(client, world.org.id, world.grand, "sast"))["enforcement_mode"] == "block"


# ---------------------------------------------------------------------------
# Group moves take the organization first (PR #840 review)
# ---------------------------------------------------------------------------


async def test_a_group_move_and_a_policy_insert_for_the_group_do_not_deadlock(
    client: AsyncClient, enabled: None
) -> None:
    """A third session holds the organization; a policy insert for the
    grandchild queues on it, then a move of the grandchild. Had the move
    locked the groups first, the insert (holding the organization next) would
    wait on the grandchild's row for its foreign key while the move waits on
    the organization: a deadlock. Both take the organization first now."""
    from services import group_service

    world = await _world(client)
    holder = _factory(client)()

    async def move() -> None:
        async with _factory(client)() as session:
            actor = await principal(session, world.super_admin)
            await group_service.reparent(
                session, actor=actor, group_id=world.grand.id, new_parent_id=world.sibling.id
            )

    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == world.org.id).with_for_update()
        )
        write = asyncio.ensure_future(
            client.put(
                _group_path(world.grand, "sast"),
                json={"enforcement_mode": "block"},
                headers=_bearer(world.child_admin),
            )
        )
        await _until_waiters(client, 1)
        moved = asyncio.ensure_future(move())
        await _until_waiters(client, 2)
        await holder.rollback()
        written, _ = await asyncio.gather(write, moved)
    finally:
        await holder.close()
    assert written.status_code == 200, written.text
    assert (await _row(client, world.org.id, world.grand, "sast"))["enforcement_mode"] == "block"
    async with _factory(client)() as session:
        from models.auth import Group

        parent = (
            await session.execute(select(Group.parent_group_id).where(Group.id == world.grand.id))
        ).scalar_one()
    assert parent == world.sibling.id


async def test_a_group_move_that_waits_too_long_is_busy(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import group_service

    monkeypatch.setattr(group_service, "_LOCK_TIMEOUT_SECONDS", 0.2)
    world = await _world(client)
    holder = _factory(client)()
    try:
        await holder.execute(
            select(Organization.id).where(Organization.id == world.org.id).with_for_update()
        )
        response = await client.post(
            f"/v1/admin/teams/{world.grand.id}/reparent",
            json={"new_parent_id": str(world.sibling.id)},
            headers=_bearer(world.super_admin),
        )
    finally:
        await holder.rollback()
        await holder.close()
    assert response.status_code == 503, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    async with _factory(client)() as session:
        from models.auth import Group

        parent = (
            await session.execute(select(Group.parent_group_id).where(Group.id == world.grand.id))
        ).scalar_one()
    assert parent == world.child.id


async def _demoted_during_the_wait(client: AsyncClient, world: PolicyWorld, user: User, call):
    """Run ``call(session, actor)`` in a session that already holds ``user``
    (loaded before the wait, as sign-in does) while a third session holds the
    organization; demote ``user`` in another session meanwhile. Returns what
    ``call`` raised, or None."""
    holder = _factory(client)()
    async with _factory(client)() as session:
        # Held and not committed: the User stays in the identity map with the
        # flags read here, as the request's own session holds it after sign-in.
        held = (await session.execute(select(User).where(User.id == user.id))).scalar_one()
        actor = await principal(session, user)
        assert actor.is_superuser and held.is_superuser
        try:
            await holder.execute(
                select(Organization.id).where(Organization.id == world.org.id).with_for_update()
            )

            async def attempt() -> Exception | None:
                try:
                    await call(session, actor)
                except Exception as exc:  # noqa: BLE001 - the refusal is the result
                    return exc
                return None

            pending = asyncio.ensure_future(attempt())
            await _until_waiters(client, 1)
            async with _factory(client)() as other:
                await other.execute(
                    update(User).where(User.id == user.id).values(is_superuser=False)
                )
                await other.commit()
            await holder.commit()
            result = await pending
            del held
            return result
        finally:
            await holder.close()


async def test_a_super_admin_demoted_during_the_wait_does_not_write_the_settings(
    client: AsyncClient, enabled: None
) -> None:
    world = await _world(client)

    async def call(session: Any, actor: Any) -> None:
        await cps.write_settings(
            session, actor, organization_id=world.org.id, changes={"gate_policy_floor": True}
        )

    refused = await _demoted_during_the_wait(client, world, world.super_admin, call)
    assert isinstance(refused, cps.CheckPolicyNotFound), refused
    async with _factory(client)() as session:
        org = await session.get(Organization, world.org.id)
        assert org is not None and org.gate_policy_floor is False


@pytest.mark.parametrize("approve", [True, False])
async def test_a_super_admin_demoted_during_the_wait_does_not_decide(
    client: AsyncClient, enabled: None, approve: bool
) -> None:
    """Organization-wide: a super admin's decision. Demoted while waiting,
    the decider no longer sees it (404), approving or rejecting."""
    from services import change_request_service as crs

    world = await _world(client)
    setting = await client.put(
        f"/v1/check-policies/organizations/{world.org.id}/settings",
        json={"policy_change_approval": "off"},
        headers=_bearer(world.super_admin),
    )
    request_id = uuid.UUID(setting.json()["change_request_id"])

    async def call(session: Any, actor: Any) -> None:
        await crs.decide_request(session, actor, request_id, approve=approve)

    refused = await _demoted_during_the_wait(client, world, world.super_admin2, call)
    assert isinstance(refused, crs.ChangeRequestNotFound), refused
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, request_id)
        assert request is not None and request.state == "pending"
        org = await session.get(Organization, world.org.id)
        assert org is not None and org.policy_change_approval == "loosening_only"


async def test_a_super_admin_demoted_during_the_wait_does_not_withdraw_a_group_request(
    client: AsyncClient, enabled: None
) -> None:
    """The requester's own group request: a super admin with no membership
    sees it only while a super admin."""
    from services import change_request_service as crs

    world = await _world(client)
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.super_admin),
    )
    request_id = uuid.UUID(requested.json()["change_request_id"])

    async def call(session: Any, actor: Any) -> None:
        await crs.cancel_request(session, actor, request_id)

    refused = await _demoted_during_the_wait(client, world, world.super_admin, call)
    assert isinstance(refused, crs.ChangeRequestNotFound), refused
    async with _factory(client)() as session:
        request = await session.get(ChangeRequest, request_id)
        assert request is not None and request.state == "pending"


async def test_a_group_deleted_during_the_wait_is_404_even_for_a_super_admin(
    client: AsyncClient, enabled: None
) -> None:
    """A super admin reaches any group, so only the group's own row, read
    under the lock, tells that it is gone: 404, not a failed insert."""
    world = await _world(client)

    async def call():
        return await client.put(
            _group_path(world.empty, "sast"),
            json={"enforcement_mode": "block"},
            headers=_bearer(world.super_admin),
        )

    async def remove(holder: Any) -> None:
        await holder.execute(delete(Team).where(Team.id == world.empty.id))

    answered = await _while_holding_the_organization(client, world, call, remove)
    assert answered.status_code == 404, answered.text


async def test_a_demoted_super_admin_who_administers_the_group_still_needs_every_group(
    client: AsyncClient, enabled: None
) -> None:
    """Administrator of the child, direct viewer of the grandchild, and a
    super admin until the wait: the re-check passes on the child, so only
    the authority check, judged on the principal as committed, refuses."""
    from services import change_request_service as crs
    from tests._helpers import make_membership

    world = await _world(client)
    async with _factory(client)() as session:
        await make_membership(
            session, user=world.super_admin2, team=world.child, role="group_admin"
        )
        await make_membership(session, user=world.super_admin2, team=world.grand, role="viewer")
    await _put_row(client, world, world.child, "sast", enforcement_mode="block")
    requested = await client.put(
        _group_path(world.child, "sast"),
        json={"enforcement_mode": "observe"},
        headers=_bearer(world.child_admin),
    )
    request_id = uuid.UUID(requested.json()["change_request_id"])

    async def call(session: Any, actor: Any) -> None:
        await crs.decide_request(session, actor, request_id, approve=True)

    refused = await _demoted_during_the_wait(client, world, world.super_admin2, call)
    assert isinstance(refused, crs.ChangeRequestForbidden), refused
    assert (await _row(client, world.org.id, world.child, "sast"))["enforcement_mode"] == "block"
