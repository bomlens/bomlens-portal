# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Hold release, dismissal and scan target retirement (stage 2a, unit 2a-10)
over HTTP on real Postgres.

Every hold is made by the real ingest path (``run_ingest``) from the recorded
Checkov output (hardening rule 3): a baseline of 21 findings, then a run of
the same tool with every result gone, which the default drop limits hold.
Each baseline run names a baseline key designation whose designator and key
maker are two Group Admins of the group (contract 4.5). Every change goes
through the routes of the full application (rule 6), and the retention task
and the transition approval route are executed, not imported.

What it pins: the resolution at the hold run's time and context; the
lifecycle against the ingest (hold, release or dismissal, next run); who may
not release (the designator and the key maker, and when the designator is
unknown everyone but a super admin who did not make the key); R7 (a finding
with its own open request stays in the hold); the two-person path applying
the release; a hold that closes by any path closing its waiting request;
retention closing a hold with nothing left; a direct retirement holding
without resolving, and a dismissed retirement hold not opened again on the
same evidence; permission before state; the judgment lock; one audit row per
change.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response

from core.security import CurrentUser, create_access_token
from models import User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_ingest import ingest_run, seed_upload
from tests.integration.test_security_finding_ingest import (
    CHECKOV,
    CHECKOV_RULE,
    checkov_without_rule,
    drop_results,
    variant,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

GATE = "iac"
REASON = "the module was removed, the drop is real"
EMPTY = variant(fx.CHECKOV, drop_results(lambda r: False, prune_rules=True))


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def states_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "1000/minute")


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    return _ensure_state(client._transport.app)  # type: ignore[attr-defined]


def _auth(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


# ---------------------------------------------------------------------------
# Scene
# ---------------------------------------------------------------------------


@dataclass
class Scene:
    group_id: uuid.UUID
    project_id: uuid.UUID
    other_project_id: uuid.UUID
    designation_id: uuid.UUID
    people: dict[str, User]
    runs: dict[str, uuid.UUID] = field(default_factory=dict)
    t0: datetime = field(default_factory=lambda: datetime.now(tz=UTC) - timedelta(days=5))

    def __getattr__(self, name: str) -> User:
        people: dict[str, User] = self.__dict__.get("people", {})
        if name in people:
            return people[name]
        raise AttributeError(name)


def _upload(scene: Scene, data: bytes, *, hours: float, **columns: Any) -> uuid.UUID:
    run_id = seed_upload(
        columns.pop("project_id", scene.project_id),
        data,
        check_type=columns.pop("check_type", GATE),
        received_at=scene.t0 + timedelta(hours=hours),
        baseline_designation_id=columns.pop("baseline_designation_id", scene.designation_id),
        **columns,
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


async def upload(scene: Scene, data: bytes, *, hours: float, **columns: Any) -> uuid.UUID:
    return await asyncio.to_thread(_upload, scene, data, hours=hours, **columns)


async def _scene(client: AsyncClient, *, policy: list[str] | None = None) -> Scene:
    from models import GatePolicy, ProjectSecurityCheckBaselineKey
    from services.api_key_service import issue_api_key

    async with _factory(client)() as s:
        org = await make_organization(s)
        group = await make_team(s, organization=org)
        other = await make_team(s, organization=org)
        project = await make_project(s, team=group)
        other_project = await make_project(s, team=group)
        people: dict[str, User] = {}
        for name, team, role in (
            ("viewer", group, "viewer"),
            ("developer", group, "developer"),
            ("admin", group, "group_admin"),
            ("admin2", group, "group_admin"),
            ("designator", group, "group_admin"),
            ("minter", group, "group_admin"),
            ("outsider", other, "group_admin"),
        ):
            people[name] = await make_user(s)
            await make_membership(s, user=people[name], team=team, role=role)
        people["super_admin"] = await make_user(s, is_superuser=True)
        if policy is not None:
            s.add(
                GatePolicy(organization_id=org.id, team_id=None, approval_required_statuses=policy)
            )
        root = people["super_admin"]
        key, _plain = await issue_api_key(
            s,
            CurrentUser(id=root.id, email=root.email, role="super_admin", is_superuser=True),
            name="ci",
            scope="project",
            team_id=None,
            project_id=project.id,
        )
        designation = ProjectSecurityCheckBaselineKey(
            project_id=project.id,
            check_type=GATE,
            api_key_id=key.id,
            declared_default_branch=True,
            declared_full_scope=True,
            declared_unfiltered=True,
            key_kind="group_admin_issued",
            designated_by_user_id=people["designator"].id,
            key_minted_by_user_id=people["minter"].id,
        )
        s.add(designation)
        await s.commit()
        return Scene(
            group_id=group.id,
            project_id=project.id,
            other_project_id=other_project.id,
            designation_id=designation.id,
            people=people,
        )


async def _drop_hold(client: AsyncClient, **kw: Any) -> tuple[Scene, uuid.UUID]:
    """21 findings, then a run with all of them gone: one drop hold."""
    scene = await _scene(client, **kw)
    scene.runs["base"] = await upload(scene, CHECKOV, hours=0)
    scene.runs["held"] = await upload(scene, EMPTY, hours=1)
    [hold] = await _holds(client, scene)
    assert (hold.reason, hold.status, hold.finding_count) == ("drop", "open", 21)
    return scene, hold.id


async def _rows(client: AsyncClient, statement: Any) -> list[Any]:
    async with _factory(client)() as s:
        return list((await s.execute(statement)).scalars())


async def _holds(client: AsyncClient, scene: Scene) -> list[Any]:
    from models import SecurityFindingHold as H

    return await _rows(
        client, sa.select(H).where(H.project_id == scene.project_id).order_by(H.created_at)
    )


async def _hold(client: AsyncClient, hold_id: uuid.UUID) -> Any:
    from models import SecurityFindingHold

    async with _factory(client)() as s:
        return await s.get(SecurityFindingHold, hold_id)


async def _findings(client: AsyncClient, scene: Scene) -> list[Any]:
    from models import SecurityFinding as F

    return await _rows(
        client,
        sa.select(F).where(F.project_id == scene.project_id, F.check_type == GATE).order_by(F.id),
    )


async def _targets(client: AsyncClient, scene: Scene) -> dict[uuid.UUID, tuple[str, Any]]:
    from models import SecurityFindingTarget as T

    rows = await _rows(client, sa.select(T).where(T.project_id == scene.project_id))
    return {row.finding_id: (row.state, row.hold_id) for row in rows}


async def _audits(client: AsyncClient, table: str, **where: Any) -> list[Any]:
    from models import AuditLog

    statement = sa.select(AuditLog).where(AuditLog.target_table == table)
    for column, value in where.items():
        statement = statement.where(getattr(AuditLog, column) == value)
    return await _rows(client, statement.order_by(AuditLog.created_at))


async def _set(client: AsyncClient, model: Any, row_id: Any, **values: Any) -> None:
    async with _factory(client)() as s:
        await s.execute(sa.update(model).where(model.id == row_id).values(**values))
        await s.commit()


async def _db_now(client: AsyncClient) -> datetime:
    async with _factory(client)() as s:
        now: datetime = (await s.execute(sa.select(sa.func.now()))).scalar_one()
        return now


async def _received_at(client: AsyncClient, run_id: uuid.UUID) -> datetime:
    from models import SecurityCheckRun

    async with _factory(client)() as s:
        run = await s.get(SecurityCheckRun, run_id)
        assert run is not None
        received: datetime = run.received_at
        return received


async def _open_request(
    client: AsyncClient,
    scene: Scene,
    *,
    finding_id: Any = None,
    hold_id: Any = None,
    target: str = "false_positive",
) -> uuid.UUID:
    """A pending request, as the approval route leaves it."""
    from models import TransitionApproval

    async with _factory(client)() as s:
        row = TransitionApproval(
            team_id=scene.group_id,
            target_status="fixed" if hold_id is not None else target,
            justification="the reason a reviewer can judge",
            requested_by_user_id=scene.admin2.id,
            security_finding_id=finding_id,
            hold_id=hold_id,
        )
        s.add(row)
        await s.commit()
        return row.id


async def _approval(client: AsyncClient, approval_id: Any) -> Any:
    from models import TransitionApproval

    async with _factory(client)() as s:
        return await s.get(TransitionApproval, uuid.UUID(str(approval_id)))


def _base(scene: Scene, gate: str = GATE) -> str:
    return f"/v1/projects/{scene.project_id}/security-checks/{gate}"


async def decide(
    client: AsyncClient,
    who: User,
    scene: Scene,
    action: str,
    hold_ids: list[Any],
    *,
    gate: str = GATE,
    justification: str = REASON,
) -> Response:
    return await client.post(
        f"{_base(scene, gate)}/holds:{action}",
        headers=_auth(who),
        json={"hold_ids": [str(h) for h in hold_ids], "justification": justification},
    )


async def release(client: AsyncClient, who: User, scene: Scene, hold_id: Any) -> Response:
    return await decide(client, who, scene, "release", [hold_id])


def _only(response: Response) -> dict[str, Any]:
    assert response.status_code == 200, response.text
    [row] = response.json()["results"]
    return dict(row)


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


async def test_the_list_shows_a_hold_with_its_unit_counts_and_run(client: AsyncClient) -> None:
    scene, hold_id = await _drop_hold(client)

    response = await client.get(f"{_base(scene)}/holds", headers=_auth(scene.viewer))

    assert response.status_code == 200, response.text
    [item] = response.json()["items"]
    assert item["id"] == str(hold_id)
    assert (item["reason"], item["status"], item["finding_count"], item["held_count"]) == (
        "drop",
        "open",
        21,
        21,
    )
    assert item["unit"]["tool_family"] == "checkov"
    assert item["run_id"] == str(scene.runs["held"])
    assert datetime.fromisoformat(item["run_received_at"]) == await _received_at(
        client, scene.runs["held"]
    )
    assert (item["designator_known"], item["pending_approval_id"]) == (True, None)
    approval = await _open_request(client, scene, hold_id=hold_id)
    again = await client.get(f"{_base(scene)}/holds", headers=_auth(scene.viewer))
    assert again.json()["items"][0]["pending_approval_id"] == str(approval)
    other_gate = await client.get(f"{_base(scene, 'sast')}/holds", headers=_auth(scene.viewer))
    assert other_gate.json()["items"] == []


async def test_the_list_pages_newest_first_and_filters_by_status(client: AsyncClient) -> None:
    scene, first = await _drop_hold(client)
    await upload(scene, CHECKOV, hours=2)  # back: the first hold is dismissed
    await upload(scene, EMPTY, hours=3)  # gone again: a second hold
    second = (await _holds(client, scene))[-1].id
    url = f"{_base(scene)}/holds"

    page1 = (await client.get(url, params={"limit": 1}, headers=_auth(scene.viewer))).json()
    page2 = (
        await client.get(
            url, params={"limit": 1, "cursor": page1["next_cursor"]}, headers=_auth(scene.viewer)
        )
    ).json()
    open_only = (
        await client.get(url, params={"status": "open"}, headers=_auth(scene.viewer))
    ).json()
    bad = await client.get(url, params={"cursor": "nonsense"}, headers=_auth(scene.viewer))

    assert [i["id"] for i in page1["items"]] == [str(second)]
    assert [i["id"] for i in page2["items"]] == [str(first)]
    assert page2["next_cursor"] is None
    assert page2["items"][0]["status"] == "dismissed"
    assert [i["id"] for i in open_only["items"]] == [str(second)]
    assert bad.status_code == 422, bad.text


# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------


async def test_a_release_resolves_at_the_hold_runs_time_then_a_new_run_reopens(
    client: AsyncClient,
) -> None:
    """Lifecycle: hold, release, the next run shows them again."""
    scene, hold_id = await _drop_hold(client)
    held_at = await _received_at(client, scene.runs["held"])

    row = _only(await release(client, scene.admin, scene, hold_id))

    assert (row["success"], row["hold_status"], row["released_count"], row["resolved_count"]) == (
        True,
        "released",
        21,
        21,
    )
    findings = await _findings(client, scene)
    assert {(f.status, f.resolution_context, f.resolved_at) for f in findings} == {
        ("fixed", "drop_hold", held_at)
    }
    assert set((await _targets(client, scene)).values()) == {("absent", None)}
    hold = await _hold(client, hold_id)
    assert (hold.status, hold.decided_by_user_id) == ("released", scene.admin.id)
    # One audit row per finding and one for the hold, under the person.
    per_finding = await _audits(client, "security_findings", actor_user_id=scene.admin.id)
    assert len(per_finding) == 21
    assert {a.diff["reason"] for a in per_finding} == {"security_finding_hold_released"}
    assert {a.diff["hold_id"] for a in per_finding} == {str(hold_id)}
    [hold_audit] = await _audits(
        client, "security_finding_holds", target_id=str(hold_id), actor_user_id=scene.admin.id
    )
    assert hold_audit.diff["status"] == "released"
    assert hold_audit.diff["justification"] == REASON
    assert hold_audit.group_id == scene.group_id

    await upload(scene, CHECKOV, hours=2)
    assert {(f.status, f.reopened_count) for f in await _findings(client, scene)} == {("new", 1)}


async def test_a_finding_another_unit_still_shows_leaves_the_hold_open(
    client: AsyncClient,
) -> None:
    """The release resolves only what no other active unit shows."""
    scene, hold_id = await _drop_hold(client)
    await upload(scene, CHECKOV, hours=1.5, scan_target="other")

    row = _only(await release(client, scene.admin, scene, hold_id))

    assert (row["released_count"], row["resolved_count"]) == (21, 0)
    assert {f.status for f in await _findings(client, scene)} == {"new"}


async def test_a_person_s_closed_status_records_the_resolution_only(client: AsyncClient) -> None:
    from models import SecurityFinding

    scene, hold_id = await _drop_hold(client)
    finding = (await _findings(client, scene))[0]
    await _set(client, SecurityFinding, finding.id, status="false_positive")

    _only(await release(client, scene.admin, scene, hold_id))

    after = {f.id: f for f in await _findings(client, scene)}
    assert after[finding.id].status == "false_positive"
    assert after[finding.id].resolved_at == await _received_at(client, scene.runs["held"])
    assert after[finding.id].resolution_context == "drop_hold"


@pytest.mark.parametrize("holder", ["designator", "minter"])
async def test_the_baseline_key_holders_may_not_release(client: AsyncClient, holder: str) -> None:
    scene, hold_id = await _drop_hold(client)

    row = _only(await release(client, getattr(scene, holder), scene, hold_id))

    assert (row["success"], row["status_code"], row["error"]) == (
        False,
        403,
        "baseline_key_holder",
    )
    assert (await _hold(client, hold_id)).status == "open"
    assert {f.status for f in await _findings(client, scene)} == {"new"}


async def test_a_key_holder_hears_403_before_the_hold_is_closed(client: AsyncClient) -> None:
    """Rule 1 within a row: who before what state the hold is in."""
    scene, hold_id = await _drop_hold(client)
    _only(await decide(client, scene.admin, scene, "dismiss", [hold_id]))

    by_holder = _only(await release(client, scene.designator, scene, hold_id))
    by_admin = _only(await release(client, scene.admin2, scene, hold_id))

    assert (by_holder["status_code"], by_holder["error"]) == (403, "baseline_key_holder")
    assert (by_admin["status_code"], by_admin["error"]) == (409, "hold_closed")


@pytest.mark.parametrize("gone", ["designator", "designation"])
async def test_an_unknown_designator_leaves_the_release_to_a_super_admin(
    client: AsyncClient, gone: str
) -> None:
    from models import ProjectSecurityCheckBaselineKey, SecurityCheckRun

    scene, hold_id = await _drop_hold(client)
    if gone == "designator":
        await _set(
            client,
            ProjectSecurityCheckBaselineKey,
            scene.designation_id,
            designated_by_user_id=None,
        )
    else:
        await _set(client, SecurityCheckRun, scene.runs["held"], baseline_designation_id=None)

    by_admin = _only(await release(client, scene.admin, scene, hold_id))
    listed = await client.get(f"{_base(scene)}/holds", headers=_auth(scene.viewer))
    by_root = _only(await release(client, scene.super_admin, scene, hold_id))

    assert (by_admin["status_code"], by_admin["error"]) == (403, "designator_unknown")
    assert listed.json()["items"][0]["designator_known"] is False
    assert (by_root["success"], by_root["hold_status"]) == (True, "released")


async def test_a_super_admin_who_made_the_key_may_not_release_for_an_unknown_designator(
    client: AsyncClient,
) -> None:
    from models import ProjectSecurityCheckBaselineKey

    scene, hold_id = await _drop_hold(client)
    await _set(
        client,
        ProjectSecurityCheckBaselineKey,
        scene.designation_id,
        designated_by_user_id=None,
        key_minted_by_user_id=scene.super_admin.id,
    )

    row = _only(await release(client, scene.super_admin, scene, hold_id))

    assert (row["status_code"], row["error"]) == (403, "designator_unknown")


async def test_a_finding_with_its_own_request_stays_in_the_hold(client: AsyncClient) -> None:
    """R7, then the lifecycle: the request is decided and a second release
    takes the rest and closes the hold."""
    from models import TransitionApproval

    scene, hold_id = await _drop_hold(client)
    waiting = (await _findings(client, scene))[0]
    request_id = await _open_request(client, scene, finding_id=waiting.id)

    first = _only(await release(client, scene.admin, scene, hold_id))

    assert (first["released_count"], first["skipped_finding_ids"], first["hold_status"]) == (
        20,
        [str(waiting.id)],
        "open",
    )
    assert (await _hold(client, hold_id)).status == "open"
    assert (await _targets(client, scene))[waiting.id] == ("held", hold_id)
    statuses = {f.id: f.status for f in await _findings(client, scene)}
    assert statuses.pop(waiting.id) == "new"
    assert set(statuses.values()) == {"fixed"}
    [partial] = await _audits(client, "security_finding_holds", actor_user_id=scene.admin.id)
    assert partial.diff["reason"] == "security_finding_hold_partly_released"

    await _set(client, TransitionApproval, request_id, state="rejected", decided_at=sa.func.now())
    second = _only(await release(client, scene.admin, scene, hold_id))

    assert (second["released_count"], second["hold_status"]) == (1, "released")
    assert {f.status for f in await _findings(client, scene)} == {"fixed"}


async def test_a_hold_whose_every_finding_has_a_request_refuses_the_release(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "1")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.01")
    scene = await _scene(client)
    await upload(scene, CHECKOV, hours=0)
    await upload(scene, variant(fx.CHECKOV, _drop_one), hours=1)
    [hold] = await _holds(client, scene)
    [held] = [f for f, (state, _) in (await _targets(client, scene)).items() if state == "held"]
    await _open_request(client, scene, finding_id=held)

    row = _only(await release(client, scene.admin, scene, hold.id))

    assert (row["status_code"], row["error"], row["skipped_finding_ids"]) == (
        409,
        "findings_have_open_requests",
        [str(held)],
    )
    assert (await _hold(client, hold.id)).status == "open"
    assert await _audits(client, "security_finding_holds", actor_user_id=scene.admin.id) == []


def _drop_one(document: dict[str, Any]) -> None:
    document["runs"][0]["results"].pop()


# ---------------------------------------------------------------------------
# Dismissal
# ---------------------------------------------------------------------------


async def test_a_dismissal_keeps_the_findings_open_and_the_next_run_judges_again(
    client: AsyncClient,
) -> None:
    scene, hold_id = await _drop_hold(client)

    row = _only(await decide(client, scene.admin, scene, "dismiss", [hold_id]))

    assert (row["hold_status"], row["returned_count"]) == ("dismissed", 21)
    assert set((await _targets(client, scene)).values()) == {("present", None)}
    assert {f.status for f in await _findings(client, scene)} == {"new"}
    assert await _audits(client, "security_findings", actor_user_id=scene.admin.id) == []
    [audit] = await _audits(client, "security_finding_holds", actor_user_id=scene.admin.id)
    assert (audit.diff["reason"], audit.diff["status"]) == (
        "security_finding_hold_dismissed",
        "dismissed",
    )
    hold = await _hold(client, hold_id)
    assert (hold.status, hold.decided_by_user_id) == ("dismissed", scene.admin.id)

    # Still gone in the next run: judged again, a new hold.
    await upload(scene, EMPTY, hours=2)
    holds = await _holds(client, scene)
    assert [(h.status, h.reason) for h in holds] == [("dismissed", "drop"), ("open", "drop")]


async def test_a_key_holder_may_dismiss(client: AsyncClient) -> None:
    """Dismissal keeps findings open; contract 4.5 limits only the release."""
    scene, hold_id = await _drop_hold(client)

    row = _only(await decide(client, scene.designator, scene, "dismiss", [hold_id]))

    assert row["hold_status"] == "dismissed"


async def test_a_batch_answers_per_hold_in_request_order(client: AsyncClient) -> None:
    scene, hold_id = await _drop_hold(client)
    stranger = uuid.uuid4()

    response = await decide(client, scene.admin, scene, "dismiss", [stranger, hold_id, hold_id])

    body = response.json()
    assert (body["total"], body["succeeded"], body["failed"]) == (2, 1, 1)
    assert [(r["hold_id"], r["status_code"]) for r in body["results"]] == [
        (str(stranger), 404),
        (str(hold_id), 200),
    ]


async def test_a_hold_named_under_another_check_is_not_found(client: AsyncClient) -> None:
    scene, hold_id = await _drop_hold(client)

    row = _only(await decide(client, scene.admin, scene, "release", [hold_id], gate="sast"))

    assert (row["status_code"], row["error"]) == (404, "not_found")
    assert (await _hold(client, hold_id)).status == "open"


# ---------------------------------------------------------------------------
# Two people
# ---------------------------------------------------------------------------


async def test_with_fixed_given_to_two_people_the_release_is_a_request(
    client: AsyncClient,
) -> None:
    scene, hold_id = await _drop_hold(client, policy=["fixed"])

    direct = _only(await release(client, scene.admin, scene, hold_id))
    assert (direct["status_code"], direct["error"]) == (409, "approval_required")
    opened = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.admin),
        json={"hold_id": str(hold_id), "target_status": "fixed", "justification": REASON},
    )
    by_holder = await client.post(
        f"/v1/transition-approvals/{opened.json()['id']}/decision",
        headers=_auth(scene.designator),
        json={"approve": True},
    )
    approved = await client.post(
        f"/v1/transition-approvals/{opened.json()['id']}/decision",
        headers=_auth(scene.admin2),
        json={"approve": True, "note": "checked"},
    )

    assert opened.status_code == 201, opened.text
    assert by_holder.status_code == 403 and by_holder.json()["reason"] == "baseline_key_holder"
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "approved"
    row = await _approval(client, opened.json()["id"])
    assert row.applied_at is not None
    # The request being approved is not closed with its hold as well.
    closing = await _audits(client, "transition_approvals", target_id=opened.json()["id"])
    assert "transition_approval_closed_with_hold" not in [a.diff.get("reason") for a in closing]
    hold = await _hold(client, hold_id)
    assert (hold.status, hold.decided_by_user_id) == ("released", scene.admin2.id)
    findings = await _findings(client, scene)
    assert {(f.status, f.resolution_context) for f in findings} == {("fixed", "drop_hold")}
    per_finding = await _audits(client, "security_findings", actor_user_id=scene.admin2.id)
    assert len(per_finding) == 21
    assert {a.diff["approval_id"] for a in per_finding} == {opened.json()["id"]}


async def test_an_approval_that_would_release_nothing_is_refused(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "1")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.01")
    scene = await _scene(client, policy=["fixed"])
    await upload(scene, CHECKOV, hours=0)
    await upload(scene, variant(fx.CHECKOV, _drop_one), hours=1)
    [hold] = await _holds(client, scene)
    [held] = [f for f, (state, _) in (await _targets(client, scene)).items() if state == "held"]
    await _open_request(client, scene, finding_id=held)
    request_id = await _open_request(client, scene, hold_id=hold.id)

    approved = await client.post(
        f"/v1/transition-approvals/{request_id}/decision",
        headers=_auth(scene.admin),
        json={"approve": True},
    )

    assert approved.status_code == 409, approved.text
    assert approved.json()["reason"] == "subject_state"
    assert (await _approval(client, request_id)).state == "pending"
    assert (await _hold(client, hold.id)).status == "open"


async def test_an_unknown_designator_leaves_the_decision_to_a_super_admin(
    client: AsyncClient,
) -> None:
    from models import ProjectSecurityCheckBaselineKey

    scene, hold_id = await _drop_hold(client, policy=["fixed"])
    await _set(
        client, ProjectSecurityCheckBaselineKey, scene.designation_id, designated_by_user_id=None
    )
    request_id = await _open_request(client, scene, hold_id=hold_id)
    url = f"/v1/transition-approvals/{request_id}/decision"

    by_admin = await client.post(url, headers=_auth(scene.admin), json={"approve": True})
    by_root = await client.post(url, headers=_auth(scene.super_admin), json={"approve": True})

    assert by_admin.status_code == 403 and by_admin.json()["reason"] == "baseline_key_holder"
    assert by_root.status_code == 200, by_root.text
    assert (await _hold(client, hold_id)).status == "released"


# ---------------------------------------------------------------------------
# Waiting requests on a hold that closes
# ---------------------------------------------------------------------------


async def test_a_hold_an_upload_empties_closes_its_waiting_request(client: AsyncClient) -> None:
    scene, hold_id = await _drop_hold(client, policy=["fixed"])
    request_id = await _open_request(client, scene, hold_id=hold_id)

    await upload(scene, CHECKOV, hours=2)

    assert (await _hold(client, hold_id)).status == "dismissed"
    row = await _approval(client, request_id)
    assert (row.state, row.decided_by_user_id, row.applied_at) == ("rejected", None, None)
    assert row.decision_note.startswith("closed without a decision")
    closing = [
        a
        for a in await _audits(client, "transition_approvals", target_id=str(request_id))
        if a.action == "update"
    ]
    assert [a.diff["reason"] for a in closing] == ["transition_approval_closed_with_hold"]


async def test_a_dismissal_closes_the_waiting_release_request(client: AsyncClient) -> None:
    scene, hold_id = await _drop_hold(client)
    request_id = await _open_request(client, scene, hold_id=hold_id)

    _only(await decide(client, scene.admin, scene, "dismiss", [hold_id]))

    row = await _approval(client, request_id)
    assert (row.state, row.decided_by_user_id) == ("rejected", None)


async def test_retention_closes_a_hold_with_nothing_left_in_it(client: AsyncClient) -> None:
    """Executes the retention task (rule 6). A held target can leave without
    the judgment only with its row; this removes the rows' hold directly."""
    from models import SecurityFindingTarget
    from tasks.security_check_retention import security_check_retention_task

    scene, hold_id = await _drop_hold(client)
    request_id = await _open_request(client, scene, hold_id=hold_id)
    async with _factory(client)() as s:
        await s.execute(
            sa.update(SecurityFindingTarget)
            .where(SecurityFindingTarget.hold_id == hold_id)
            .values(state="present", hold_id=None, hold_reason=None)
        )
        await s.commit()

    summary = await asyncio.to_thread(lambda: security_check_retention_task.apply().get())

    assert summary["holds_closed"] >= 1
    hold = await _hold(client, hold_id)
    assert (hold.status, hold.decided_by_user_id) == ("dismissed", None)
    assert (await _approval(client, request_id)).state == "rejected"
    audits = await _audits(client, "security_finding_holds", target_id=str(hold_id))
    assert [a.diff["reason"] for a in audits][-1] == "security_finding_hold_emptied"


async def test_retention_leaves_a_hold_with_targets_open(client: AsyncClient) -> None:
    from tasks.security_check_retention import security_check_retention_task

    scene, hold_id = await _drop_hold(client)

    await asyncio.to_thread(lambda: security_check_retention_task.apply().get())

    assert (await _hold(client, hold_id)).status == "open"


# ---------------------------------------------------------------------------
# Retirement
# ---------------------------------------------------------------------------


async def _two_targets(client: AsyncClient) -> tuple[Scene, dict[str, Any]]:
    """``old`` shows every finding; ``live`` all but the three of one rule."""
    from models import SecurityCheckUnit as U

    scene = await _scene(client)
    await upload(scene, CHECKOV, hours=0, scan_target="old")
    await upload(scene, checkov_without_rule(), hours=1, scan_target="live")
    units = await _rows(client, sa.select(U).where(U.project_id == scene.project_id))
    return scene, {u.scan_target: u for u in units}


async def retire(client: AsyncClient, who: User, scene: Scene, unit_ids: list[Any]) -> Response:
    return await client.post(
        f"{_base(scene)}/targets/retire",
        headers=_auth(who),
        json={"unit_ids": [str(u) for u in unit_ids], "reason": "the old stack was deleted"},
    )


async def test_retiring_a_target_holds_what_only_it_shows_and_resolves_nothing(
    client: AsyncClient,
) -> None:
    from models import SecurityCheckUnit

    scene, units = await _two_targets(client)

    response = await retire(client, scene.admin, scene, [units["old"].id])

    assert response.status_code == 200, response.text
    assert response.json()["findings_held"] == 3
    async with _factory(client)() as s:
        unit = await s.get(SecurityCheckUnit, units["old"].id)
    assert unit is not None
    assert (unit.retired_kind, unit.retired_reason, unit.retired_by_user_id) == (
        "manual",
        "the old stack was deleted",
        scene.admin.id,
    )
    [hold] = await _holds(client, scene)
    assert (hold.reason, hold.finding_count, hold.unit_id) == ("unit_retired", 3, unit.id)
    assert {f.status for f in await _findings(client, scene)} == {"new"}
    [audit] = await _audits(client, "security_check_units", actor_user_id=scene.admin.id)
    assert (audit.diff["retired_kind"], audit.diff["retired_reason"]) == (
        "manual",
        "the old stack was deleted",
    )

    # The person who retired it does not release what the retirement held.
    by_retirer = _only(await release(client, scene.admin, scene, hold.id))
    assert (by_retirer["status_code"], by_retirer["error"]) == (403, "target_retirer")
    assert (await _hold(client, hold.id)).status == "open"

    # Somebody else does: resolved under its own context, at the decision
    # (by the database's clock), not at the time of the last run that still
    # showed them, which would backdate the resolution.
    before = await _db_now(client)
    row = _only(await release(client, scene.admin2, scene, hold.id))
    assert row["resolved_count"] == 3
    gone = [f for f in await _findings(client, scene) if f.rule_id == CHECKOV_RULE]
    assert {(f.status, f.resolution_context) for f in gone} == {("fixed", "unit_retired_hold")}
    run_time = await _received_at(client, hold.run_id)
    assert all(f.resolved_at >= before > run_time for f in gone)


async def test_a_new_baseline_run_brings_a_retired_target_back(client: AsyncClient) -> None:
    """Lifecycle: retire, then the target is scanned again."""
    from models import SecurityCheckUnit

    scene, units = await _two_targets(client)
    await retire(client, scene.admin, scene, [units["old"].id])
    [hold] = await _holds(client, scene)

    await upload(scene, CHECKOV, hours=2, scan_target="old")

    async with _factory(client)() as s:
        unit = await s.get(SecurityCheckUnit, units["old"].id)
    assert unit is not None and unit.retired_at is None
    assert (await _hold(client, hold.id)).status == "dismissed"
    assert {f.status for f in await _findings(client, scene)} == {"new"}


async def test_a_dismissed_retirement_hold_is_not_opened_again_on_the_same_evidence(
    client: AsyncClient,
) -> None:
    """The person's answer stands for the evidence: retired again with the
    same current run (a run that did not become current brought it back),
    the findings stay present and no hold reopens."""
    from models import SecurityCheckUnit

    scene, units = await _two_targets(client)
    old = units["old"].id
    await retire(client, scene.admin, scene, [old])
    [hold] = await _holds(client, scene)
    _only(await decide(client, scene.admin, scene, "dismiss", [hold.id]))
    await _set(client, SecurityCheckUnit, old, retired_at=None, retired_kind=None,
               retired_reason=None, retired_by_user_id=None)  # fmt: skip

    again = await retire(client, scene.admin, scene, [old])

    assert again.status_code == 200, again.text
    assert again.json()["findings_held"] == 0
    assert [h.status for h in await _holds(client, scene)] == ["dismissed"]
    assert {state for state, _ in (await _targets(client, scene)).values()} == {"present"}


async def test_retiring_a_retired_or_unknown_target_changes_nothing(client: AsyncClient) -> None:
    from models import SecurityCheckUnit as U

    scene, units = await _two_targets(client)
    await retire(client, scene.admin, scene, [units["old"].id])

    retired = await retire(client, scene.admin, scene, [units["live"].id, units["old"].id])
    unknown = await retire(client, scene.admin, scene, [units["live"].id, uuid.uuid4()])
    wrong_gate = await client.post(
        f"{_base(scene, 'sast')}/targets/retire",
        headers=_auth(scene.admin),
        json={"unit_ids": [str(units["live"].id)], "reason": "the old stack was deleted"},
    )

    assert retired.status_code == 409 and retired.json()["reason"] == "unit_retired"
    assert unknown.status_code == 404, unknown.text
    assert wrong_gate.status_code == 404, wrong_gate.text
    live = (await _rows(client, sa.select(U).where(U.id == units["live"].id)))[0]
    assert live.retired_at is None


# ---------------------------------------------------------------------------
# Who, and in what order
# ---------------------------------------------------------------------------


_WRITES = ("release", "dismiss", "retire")


async def _write(client: AsyncClient, who: User, scene: Scene, write: str, hold_id: Any) -> Any:
    if write == "retire":
        unit_id = (await _hold(client, hold_id)).unit_id
        return await retire(client, who, scene, [unit_id])
    return await decide(client, who, scene, write, [hold_id])


@pytest.mark.parametrize("write", _WRITES)
async def test_permission_answers_before_an_archived_project(
    client: AsyncClient, write: str
) -> None:
    from models import Project

    scene, hold_id = await _drop_hold(client)
    await _set(client, Project, scene.project_id, archived_at=sa.func.now())

    outsider = await _write(client, scene.outsider, scene, write, hold_id)
    developer = await _write(client, scene.developer, scene, write, hold_id)
    admin = await _write(client, scene.admin, scene, write, hold_id)

    assert outsider.status_code == 404, outsider.text
    assert developer.status_code == 403, developer.text
    assert admin.status_code == 409, admin.text
    assert admin.json()["type"].endswith("security-check-project-archived")
    assert (await _hold(client, hold_id)).status == "open"


@pytest.mark.parametrize("write", [*_WRITES, "list"])
async def test_switched_off_every_route_is_not_found(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, write: str
) -> None:
    scene, hold_id = await _drop_hold(client)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")

    if write == "list":
        response = await client.get(f"{_base(scene)}/holds", headers=_auth(scene.admin))
    else:
        response = await _write(client, scene.admin, scene, write, hold_id)

    assert response.status_code == 404, response.text
    assert response.json()["type"].endswith("security-findings-disabled")


async def test_a_viewer_reads_and_an_outsider_does_not(client: AsyncClient) -> None:
    scene, _ = await _drop_hold(client)

    outsider = await client.get(f"{_base(scene)}/holds", headers=_auth(scene.outsider))
    viewer_write = await release(client, scene.viewer, scene, uuid.uuid4())

    assert outsider.status_code == 404, outsider.text
    assert viewer_write.status_code == 403, viewer_write.text


async def test_a_lock_held_too_long_answers_busy(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import security_finding_write_service as writes
    from services.security_check_ingest_service import acquire_judgment_lock_async

    monkeypatch.setattr(writes, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene, hold_id = await _drop_hold(client)
    ready = asyncio.Event()
    released = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(1.6)
            await s.rollback()
            released.set()

    async def releaser() -> tuple[Response, bool]:
        await ready.wait()
        answer = await release(client, scene.admin, scene, hold_id)
        return answer, released.is_set()

    _, (response, after_release) = await asyncio.gather(holder(), releaser())

    assert response.status_code == 503, response.text
    assert not after_release
    assert response.headers["Retry-After"] == "5"
    assert (await _hold(client, hold_id)).status == "open"


async def test_a_release_waits_for_an_upload_being_judged(client: AsyncClient) -> None:
    """The judgment lock (rule 8, alone): a dismissal committed while the
    release waits is what the release then reads."""
    from models import SecurityFindingHold
    from services.security_check_ingest_service import acquire_judgment_lock_async

    scene, hold_id = await _drop_hold(client)
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(SecurityFindingHold)
                .where(SecurityFindingHold.id == hold_id)
                .values(status="dismissed", decided_at=sa.func.now())
            )
            await s.commit()

    async def releaser() -> Response:
        await ready.wait()
        return await release(client, scene.admin, scene, hold_id)

    _, response = await asyncio.gather(holder(), releaser())

    assert _only(response)["error"] == "hold_closed"


async def test_writes_are_limited_per_person(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene, hold_id = await _drop_hold(client)
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "1/minute")

    first = await decide(client, scene.admin, scene, "dismiss", [uuid.uuid4()])
    second = await decide(client, scene.admin, scene, "dismiss", [hold_id])

    assert first.status_code == 200, first.text
    assert second.status_code == 429, second.text
    assert (await _hold(client, hold_id)).status == "open"


async def test_an_archived_project_answers_without_waiting_for_the_lock(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rule 8: the archive check before the lock answers on its own (the one
    under the lock would only answer after the wait)."""
    from models import Project
    from services import security_finding_write_service as writes
    from services.security_check_ingest_service import acquire_judgment_lock_async

    monkeypatch.setattr(writes, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene, hold_id = await _drop_hold(client)
    await _set(client, Project, scene.project_id, archived_at=sa.func.now())
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(1.6)
            await s.rollback()

    async def releaser() -> Response:
        await ready.wait()
        return await release(client, scene.admin, scene, hold_id)

    _, response = await asyncio.gather(holder(), releaser())

    assert response.status_code == 409, response.text


async def test_a_project_archived_while_waiting_is_refused_under_the_lock(
    client: AsyncClient,
) -> None:
    """Rule 8, the other layer: archived after the first check, while the
    release waits for the lock."""
    from models import Project
    from services.security_check_ingest_service import acquire_judgment_lock_async

    scene, hold_id = await _drop_hold(client)
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(Project)
                .where(Project.id == scene.project_id)
                .values(archived_at=sa.func.now())
            )
            await s.commit()

    async def releaser() -> Response:
        await ready.wait()
        return await release(client, scene.admin, scene, hold_id)

    _, response = await asyncio.gather(holder(), releaser())

    assert response.status_code == 409, response.text
    assert (await _hold(client, hold_id)).status == "open"


async def test_a_project_moved_while_waiting_is_authorized_again_as_a_group_admin(
    client: AsyncClient,
) -> None:
    """The caller administers the project's group but only develops in the
    group it moves to while the release waits for the lock: 403, nothing."""
    from models import Project
    from services.security_check_ingest_service import acquire_judgment_lock_async

    scene, hold_id = await _drop_hold(client)
    async with _factory(client)() as s:
        org_id = (
            await s.execute(
                sa.text("SELECT organization_id FROM groups WHERE id = :g"), {"g": scene.group_id}
            )
        ).scalar_one()
        from models import Organization

        target = await make_team(s, organization=await s.get(Organization, org_id))
        await make_membership(s, user=scene.admin, team=target, role="developer")
        await s.commit()
        target_id = target.id
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(Project).where(Project.id == scene.project_id).values(group_id=target_id)
            )
            await s.commit()

    async def releaser() -> Response:
        await ready.wait()
        return await release(client, scene.admin, scene, hold_id)

    _, response = await asyncio.gather(holder(), releaser())

    assert response.status_code == 403, response.text
    assert (await _hold(client, hold_id)).status == "open"


# ---------------------------------------------------------------------------
# A gate whose uploads are the secondary source (unit 2a-13's rule)
# ---------------------------------------------------------------------------

SCA = "sca"


async def _sca_scene(client: AsyncClient, *, policy: list[str] | None = None) -> Any:
    """An SCA gate judged from uploads (a Grype baseline, then a run without
    one result: a hold), and a SAST finding of the same project."""
    from models import ProjectSecurityCheckBaselineKey

    scene = await _scene(client, policy=policy)
    async with _factory(client)() as s:
        base = await s.get(ProjectSecurityCheckBaselineKey, scene.designation_id)
        assert base is not None
        designation = ProjectSecurityCheckBaselineKey(
            project_id=scene.project_id,
            check_type=SCA,
            api_key_id=base.api_key_id,
            declared_default_branch=True,
            declared_full_scope=True,
            declared_unfiltered=True,
            key_kind="group_admin_issued",
            designated_by_user_id=scene.designator.id,
            key_minted_by_user_id=scene.minter.id,
        )
        s.add(designation)
        await s.commit()
        sca_designation = designation.id
    grype = (fx.FIXTURES / fx.GRYPE_CVE).read_bytes()
    await upload(scene, grype, hours=0, check_type=SCA, baseline_designation_id=sca_designation)
    await upload(
        scene,
        variant(fx.GRYPE_CVE, _drop_one),
        hours=1,
        check_type=SCA,
        baseline_designation_id=sca_designation,
    )
    await upload(scene, CHECKOV, hours=0)
    return scene


async def _make_secondary(client: AsyncClient, scene: Scene) -> None:
    """Pin the SCA gate to the portal's own scan, as a Group Admin would. The
    row exists: judging the gate recorded its automatic source."""
    from models import ProjectSecurityCheckSetting as S

    async with _factory(client)() as s:
        updated = await s.execute(
            sa.update(S)
            .where(S.project_id == scene.project_id, S.check_type == SCA)
            .values(
                baseline_source="self_scan",
                baseline_source_origin="pinned",
                baseline_source_reason="the portal scans this repository",
                baseline_source_changed_at=sa.func.now(),
            )
        )
        assert updated.rowcount == 1
        await s.commit()


async def _of_gate(client: AsyncClient, scene: Scene, gate: str) -> list[Any]:
    from models import SecurityFinding as F

    return await _rows(
        client,
        sa.select(F)
        .where(F.project_id == scene.project_id, F.check_type == gate, F.status.is_not(None))
        .order_by(F.id),
    )


@pytest.fixture
def low_drop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "1")
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.01")


@pytest.mark.parametrize("secondary", [False, True])
async def test_a_secondary_gate_s_findings_keep_their_status(
    client: AsyncClient, low_drop: None, secondary: bool
) -> None:
    """The same change succeeds while the uploads are the baseline (control)."""
    scene = await _sca_scene(client)
    finding = (await _of_gate(client, scene, SCA))[0]
    if secondary:
        await _make_secondary(client, scene)

    response = await client.patch(
        f"/v1/projects/{scene.project_id}/findings/{finding.id}/status",
        headers=_auth(scene.developer),
        json={"status": "analyzing"},
    )

    if not secondary:
        assert response.status_code == 200, response.text
        return
    assert response.status_code == 409, response.text
    body = response.json()
    assert body["type"].endswith("security-finding-secondary-source")
    assert (body["reason"], body["check_type"]) == ("secondary_source", SCA)
    assert (await _of_gate(client, scene, SCA))[0].status == finding.status


async def test_a_bulk_change_skips_a_secondary_gate_s_findings_per_row(
    client: AsyncClient, low_drop: None
) -> None:
    scene = await _sca_scene(client)
    sca = (await _of_gate(client, scene, SCA))[0]
    sast = (await _of_gate(client, scene, GATE))[0]
    await _make_secondary(client, scene)

    response = await client.post(
        f"/v1/projects/{scene.project_id}/findings:bulk-transition",
        headers=_auth(scene.developer),
        json={"finding_ids": [str(sca.id), str(sast.id)], "target_status": "analyzing"},
    )

    assert response.status_code == 200, response.text
    rows = {r["finding_id"]: r for r in response.json()["results"]}
    assert (rows[str(sca.id)]["status_code"], rows[str(sca.id)]["error"]) == (
        409,
        "secondary_source",
    )
    assert rows[str(sast.id)]["status_code"] == 200
    assert (await _of_gate(client, scene, SCA))[0].status == sca.status


@pytest.mark.parametrize("secondary", [False, True])
async def test_a_secondary_gate_s_finding_takes_no_request(
    client: AsyncClient, low_drop: None, secondary: bool
) -> None:
    scene = await _sca_scene(client, policy=["analyzing"])
    finding = (await _of_gate(client, scene, SCA))[0]
    if secondary:
        await _make_secondary(client, scene)

    response = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.developer),
        json={
            "security_finding_id": str(finding.id),
            "target_status": "analyzing",
            "justification": REASON,
        },
    )

    if not secondary:
        assert response.status_code == 201, response.text
        return
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "subject_state"
    assert response.json()["type"].endswith("security-finding-secondary-source")


@pytest.mark.parametrize("kind", ["finding", "hold"])
async def test_a_request_opened_before_the_switch_is_not_approved_after_it(
    client: AsyncClient, low_drop: None, kind: str
) -> None:
    """Opened while the uploads were the baseline; approving it now would
    change a secondary finding. Rejecting still works."""
    scene = await _sca_scene(client, policy=["analyzing", "fixed"])
    if kind == "finding":
        finding = (await _of_gate(client, scene, SCA))[0]
        request_id = await _open_request(client, scene, finding_id=finding.id, target="analyzing")
    else:
        hold = [h for h in await _holds(client, scene) if h.check_type == SCA][0]
        request_id = await _open_request(client, scene, hold_id=hold.id)
    await _make_secondary(client, scene)
    url = f"/v1/transition-approvals/{request_id}/decision"

    approved = await client.post(url, headers=_auth(scene.admin), json={"approve": True})
    rejected = await client.post(
        url, headers=_auth(scene.admin), json={"approve": False, "note": "secondary now"}
    )

    assert approved.status_code == 409, approved.text
    assert approved.json()["type"].endswith("security-finding-secondary-source")
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["state"] == "rejected"


@pytest.mark.parametrize("secondary", [False, True])
async def test_a_secondary_gate_s_hold_is_not_released(
    client: AsyncClient, low_drop: None, secondary: bool
) -> None:
    scene = await _sca_scene(client)
    [hold] = [h for h in await _holds(client, scene) if h.check_type == SCA]
    if secondary:
        await _make_secondary(client, scene)

    row = _only(await decide(client, scene.admin, scene, "release", [hold.id], gate=SCA))

    if not secondary:
        assert row["hold_status"] == "released", row
        return
    assert (row["status_code"], row["error"]) == (409, "secondary_source")
    assert (await _hold(client, hold.id)).status == "open"
    # Dismissing resolves nothing and stays possible.
    dismissed = _only(await decide(client, scene.admin, scene, "dismiss", [hold.id], gate=SCA))
    assert dismissed["hold_status"] == "dismissed"


async def test_a_secondary_gate_s_hold_takes_no_release_request(
    client: AsyncClient, low_drop: None
) -> None:
    scene = await _sca_scene(client, policy=["fixed"])
    [hold] = [h for h in await _holds(client, scene) if h.check_type == SCA]
    await _make_secondary(client, scene)

    response = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.admin),
        json={"hold_id": str(hold.id), "target_status": "fixed", "justification": REASON},
    )

    assert response.status_code == 409, response.text
    assert response.json()["type"].endswith("security-finding-secondary-source")


# ---------------------------------------------------------------------------
# Security review follow-ups (2a-10)
# ---------------------------------------------------------------------------


async def test_the_retirer_may_not_agree_to_release_the_retirement_hold(
    client: AsyncClient,
) -> None:
    scene, units = await _two_targets(client)
    await retire(client, scene.admin, scene, [units["old"].id])
    [hold] = await _holds(client, scene)
    request_id = await _open_request(client, scene, hold_id=hold.id)
    url = f"/v1/transition-approvals/{request_id}/decision"

    by_retirer = await client.post(url, headers=_auth(scene.admin), json={"approve": True})
    by_other = await client.post(url, headers=_auth(scene.super_admin), json={"approve": True})

    assert by_retirer.status_code == 403, by_retirer.text
    assert by_retirer.json()["reason"] == "self_decision"
    assert by_retirer.json()["type"].endswith("security-finding-hold-target-retirer")
    assert by_other.status_code == 200, by_other.text
    assert (await _hold(client, hold.id)).status == "released"


@pytest.mark.parametrize("field", ["justification", "reason"])
async def test_blank_padding_does_not_count_toward_the_minimum(
    client: AsyncClient, field: str
) -> None:
    scene, units = await _two_targets(client)
    padded = "   short   " + " " * 20
    if field == "justification":
        response = await decide(
            client, scene.admin, scene, "dismiss", [uuid.uuid4()], justification=padded
        )
    else:
        response = await client.post(
            f"{_base(scene)}/targets/retire",
            headers=_auth(scene.admin),
            json={"unit_ids": [str(units["old"].id)], "reason": padded},
        )

    assert response.status_code == 422, response.text


async def test_a_decider_who_became_the_designator_while_waiting_is_refused(
    client: AsyncClient,
) -> None:
    """The exclusion is read again under the lock (rule 8, that layer alone):
    the designation changed while the decision waited."""
    from models import ProjectSecurityCheckBaselineKey
    from services.security_check_ingest_service import acquire_judgment_lock_async

    scene, hold_id = await _drop_hold(client, policy=["fixed"])
    request_id = await _open_request(client, scene, hold_id=hold_id)
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(ProjectSecurityCheckBaselineKey)
                .where(ProjectSecurityCheckBaselineKey.id == scene.designation_id)
                .values(designated_by_user_id=scene.admin.id)
            )
            await s.commit()

    async def decider() -> Response:
        await ready.wait()
        return await client.post(
            f"/v1/transition-approvals/{request_id}/decision",
            headers=_auth(scene.admin),
            json={"approve": True},
        )

    _, response = await asyncio.gather(holder(), decider())

    assert response.status_code == 403, response.text
    assert response.json()["reason"] == "baseline_key_holder"
    assert (await _hold(client, hold_id)).status == "open"


async def test_a_key_holder_is_refused_without_waiting_for_the_lock(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rule 8, the other layer: the check before the lock answers on its own."""
    from services import finding_approval_service
    from services.security_check_ingest_service import acquire_judgment_lock_async

    monkeypatch.setattr(
        finding_approval_service, "security_finding_api_lock_timeout_seconds", lambda: 1
    )
    scene, hold_id = await _drop_hold(client, policy=["fixed"])
    request_id = await _open_request(client, scene, hold_id=hold_id)
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, GATE, timeout_seconds=30)
            ready.set()
            await asyncio.sleep(1.6)
            await s.rollback()

    async def decider() -> Response:
        await ready.wait()
        return await client.post(
            f"/v1/transition-approvals/{request_id}/decision",
            headers=_auth(scene.designator),
            json={"approve": True},
        )

    _, response = await asyncio.gather(holder(), decider())

    assert response.status_code == 403, response.text
