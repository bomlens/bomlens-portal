# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The security findings write API (stage 2a, unit 2a-09) on real Postgres.

Every finding is made by the real ingest path (``run_ingest``) from recorded
tool outputs (hardening rule 3), and every change goes through the real routes
of the full application (rule 6). Each test builds its own project, since the
tests change what they read.

A scene: project ``main`` of a group, with a Semgrep baseline on ``main`` (four
``sast`` findings, ``new``), and with ``secrets`` the Gitleaks pull request
output on ``pr-7`` and the squash output as a baseline on ``main``: four
secret findings of one rule in ``config/settings.py``, two seen on each ref.

What it pins: permission before state (rule 1), the one transition matrix
shared with SCA and the gate's ban list, a secret's revocation confirmation,
the policy's two-person statuses (a request instead of a change, and the
approval applying it), the judgment lock and ``FOR UPDATE`` each on their own
(rule 8), the lifecycle against the ingest (R10), one audit row per change
with redaction (R13), and the fixed statement count of a batch.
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

from core.security import create_access_token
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
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

PR = ("pull_request_trigger",)
SECRET_RULE = "stripe-access-token"  # noqa: S105 - a rule id
SECRET_PATH = "config/settings.py"
REASON = "the input is a constant, the rule cannot apply"
REVOKED = "revoked in the provider console and rotated"
STATUSES = (
    "new",
    "analyzing",
    "exploitable",
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
)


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
    org_id: uuid.UUID
    group_id: uuid.UUID
    other_group_id: uuid.UUID
    project_id: uuid.UUID
    other_project_id: uuid.UUID
    people: dict[str, User]
    runs: dict[str, uuid.UUID] = field(default_factory=dict)
    t0: datetime = field(default_factory=lambda: datetime.now(tz=UTC) - timedelta(days=5))

    def __getattr__(self, name: str) -> User:
        people: dict[str, User] = self.__dict__.get("people", {})
        if name in people:
            return people[name]
        raise AttributeError(name)


def _upload(
    scene: Scene,
    name: str,
    *,
    gate: str,
    hours: float,
    ref: str = "main",
    reasons: tuple[str, ...] = (),
    project_id: uuid.UUID | None = None,
) -> uuid.UUID:
    run_id = seed_upload(
        project_id or scene.project_id,
        (fx.FIXTURES / name).read_bytes(),
        check_type=gate,
        reasons=reasons,
        received_at=scene.t0 + timedelta(hours=hours),
        ref=ref,
        trigger="pull_request" if reasons else "push",
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


async def upload(scene: Scene, name: str, **kw: Any) -> uuid.UUID:
    return await asyncio.to_thread(_upload, scene, name, **kw)


async def _scene(
    client: AsyncClient, *, secrets: bool = False, policy: list[str] | None = None
) -> Scene:
    from models import GatePolicy

    async with _factory(client)() as s:
        org = await make_organization(s)
        group = await make_team(s, organization=org)
        other = await make_team(s, organization=org)
        project = await make_project(s, team=group)
        other_project = await make_project(s, team=other)
        people: dict[str, User] = {}
        for name, team, role in (
            ("viewer", group, "viewer"),
            ("developer", group, "developer"),
            ("developer2", group, "developer"),
            ("admin", group, "group_admin"),
            ("admin2", group, "group_admin"),
            ("outsider", other, "group_admin"),
        ):
            people[name] = await make_user(s, full_name=f"Person {name}")
            await make_membership(s, user=people[name], team=team, role=role)
        people["super_admin"] = await make_user(s, is_superuser=True)
        if policy is not None:
            s.add(
                GatePolicy(organization_id=org.id, team_id=None, approval_required_statuses=policy)
            )
        await s.commit()
        scene = Scene(
            org_id=org.id,
            group_id=group.id,
            other_group_id=other.id,
            project_id=project.id,
            other_project_id=other_project.id,
            people=people,
        )
    scene.runs["sast"] = await upload(scene, fx.SEMGREP, gate="sast", hours=0)
    if secrets:
        scene.runs["secret_pr"] = await upload(
            scene, fx.GITLEAKS_PR, gate="secret_detection", hours=1, ref="pr-7", reasons=PR
        )
        scene.runs["secret"] = await upload(
            scene, fx.GITLEAKS_SQUASH, gate="secret_detection", hours=2
        )
    return scene


async def _findings(client: AsyncClient, project_id: uuid.UUID, gate: str) -> list[Any]:
    from models import SecurityFinding

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(SecurityFinding)
            .where(SecurityFinding.project_id == project_id, SecurityFinding.check_type == gate)
            .order_by(SecurityFinding.id)
        )
        return list(rows.scalars())


async def _finding(client: AsyncClient, finding_id: Any) -> Any:
    from models import SecurityFinding

    async with _factory(client)() as s:
        return await s.get(SecurityFinding, uuid.UUID(str(finding_id)))


async def _set(client: AsyncClient, finding_id: Any, **values: Any) -> None:
    from models import SecurityFinding

    async with _factory(client)() as s:
        await s.execute(
            sa.update(SecurityFinding).where(SecurityFinding.id == finding_id).values(**values)
        )
        await s.commit()


async def _audits(client: AsyncClient, finding_id: Any) -> list[Any]:
    from models import AuditLog

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(AuditLog)
            .where(
                AuditLog.target_table == "security_findings",
                AuditLog.target_id == str(finding_id),
                AuditLog.actor_user_id.is_not(None),
            )
            .order_by(AuditLog.created_at)
        )
        return list(rows.scalars())


def _url(scene: Scene, finding_id: Any = None, tail: str = "status") -> str:
    base = f"/v1/projects/{scene.project_id}/findings"
    return base if finding_id is None else f"{base}/{finding_id}/{tail}"


async def patch_status(
    client: AsyncClient, who: User, scene: Scene, finding_id: Any, **body: Any
) -> Response:
    return await client.patch(_url(scene, finding_id), headers=_auth(who), json=body)


async def bulk(client: AsyncClient, who: User, scene: Scene, **body: Any) -> Response:
    return await client.post(
        f"/v1/projects/{scene.project_id}/findings:bulk-transition",
        headers=_auth(who),
        json=body,
    )


async def assign(
    client: AsyncClient, who: User, scene: Scene, finding_id: Any, **body: Any
) -> Response:
    return await client.patch(_url(scene, finding_id, "assignment"), headers=_auth(who), json=body)


async def refresh(client: AsyncClient, who: User, scene: Scene, finding_id: Any) -> Response:
    return await client.post(_url(scene, finding_id, "ticket-status/refresh"), headers=_auth(who))


async def _sast(client: AsyncClient, scene: Scene) -> list[Any]:
    rows = await _findings(client, scene.project_id, "sast")
    assert len(rows) == 4 and {r.status for r in rows} == {"new"}, rows
    return rows


# ---------------------------------------------------------------------------
# Switched off, and permission before state (rule 1)
# ---------------------------------------------------------------------------


async def test_switched_off_every_write_is_404(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")

    answers = [
        await patch_status(client, scene.admin, scene, finding.id, status="analyzing"),
        await bulk(
            client, scene.admin, scene, finding_ids=[str(finding.id)], target_status="analyzing"
        ),
        await assign(client, scene.admin, scene, finding.id, ticket_key="SEC-1"),
        await refresh(client, scene.admin, scene, finding.id),
    ]
    for response in answers:
        assert response.status_code == 404, response.text
        assert response.json()["type"].endswith("/security-findings-disabled")
    after = await _finding(client, finding.id)
    assert (after.status, after.ticket_key) == ("new", None)


@pytest.mark.parametrize("state", ["ok", "archived", "stale", "no_status", "missing"])
@pytest.mark.parametrize("who", ["outsider", "viewer", "developer", "anonymous"])
async def test_permission_is_answered_before_any_state(
    client: AsyncClient, who: str, state: str
) -> None:
    from models import Project

    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    body: dict[str, Any] = {"status": "analyzing"}
    target: Any = finding.id
    if state == "archived":
        async with _factory(client)() as s:
            await s.execute(
                sa.update(Project)
                .where(Project.id == scene.project_id)
                .values(archived_at=datetime.now(tz=UTC))
            )
            await s.commit()
    elif state == "stale":
        body["expected_status"] = "analyzing"
    elif state == "no_status":
        await _set(client, finding.id, status=None)
    elif state == "missing":
        target = uuid.uuid4()

    if who == "anonymous":
        response = await client.patch(_url(scene, target), json=body)
    else:
        response = await patch_status(client, scene.people[who], scene, target, **body)

    if who == "anonymous":
        assert response.status_code == 401
    elif who == "outsider":
        assert response.status_code == 404, response.text
        assert response.json()["title"] == "Project Not Found"
    elif who == "viewer":
        assert response.status_code == 403, response.text
    else:
        expected = {"ok": 200, "archived": 409, "stale": 409, "no_status": 409, "missing": 404}
        assert response.status_code == expected[state], response.text
        if state == "missing":
            assert response.json()["title"] == "Finding Not Found"


@pytest.mark.parametrize("route", ["bulk", "assignment", "ticket"])
@pytest.mark.parametrize("who", ["outsider", "viewer", "developer"])
async def test_the_other_writes_hide_an_archived_project_first(
    client: AsyncClient, who: str, route: str
) -> None:
    from models import Project

    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, ticket_url="https://tracker.example.com/browse/SEC-1")
    async with _factory(client)() as s:
        await s.execute(
            sa.update(Project)
            .where(Project.id == scene.project_id)
            .values(archived_at=datetime.now(tz=UTC))
        )
        await s.commit()
    user = scene.people[who]
    response = {
        "bulk": lambda: bulk(
            client, user, scene, finding_ids=[str(finding.id)], target_status="analyzing"
        ),
        "assignment": lambda: assign(client, user, scene, finding.id, ticket_key="SEC-2"),
        "ticket": lambda: refresh(client, user, scene, finding.id),
    }[route]
    answer = await response()
    assert (
        answer.status_code == {"outsider": 404, "viewer": 403, "developer": 409}[who]
    ), answer.text


async def test_a_finding_of_another_project_is_not_found(client: AsyncClient) -> None:
    scene = await _scene(client)
    await upload(scene, fx.SEMGREP, gate="sast", hours=0, project_id=scene.other_project_id)
    foreign = (await _findings(client, scene.other_project_id, "sast"))[0]

    response = await patch_status(client, scene.admin, scene, foreign.id, status="analyzing")

    assert response.status_code == 404, response.text
    assert response.json()["title"] == "Finding Not Found"
    assert (await _finding(client, foreign.id)).status == "new"


# ---------------------------------------------------------------------------
# The transition matrix: one, shared with SCA, with the gate's ban list
# ---------------------------------------------------------------------------


async def test_every_pair_of_the_matrix(client: AsyncClient) -> None:
    """Every (current, target) pair through the route, against the SCA matrix
    minus the gate's ban list. Allowed pairs change the finding; the others
    answer 422 with the legal next states."""
    from services.security_finding_transition import GATE_FORBIDDEN_TARGETS
    from services.vulnerability_service import STATUS_TRANSITIONS

    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    banned = GATE_FORBIDDEN_TARGETS["sast"]
    seen = 0
    for current in STATUSES:
        for target in STATUSES:
            resolved = datetime.now(tz=UTC) if current == "fixed" else None
            await _set(client, finding.id, status=current, resolved_at=resolved)
            response = await patch_status(
                client, scene.admin, scene, finding.id, status=target, justification=REASON
            )
            legal = target in STATUS_TRANSITIONS[current] and target not in banned
            if current == target:
                assert response.status_code == 200, (current, target, response.text)
            elif legal:
                assert response.status_code == 200, (current, target, response.text)
                assert (await _finding(client, finding.id)).status == target
            else:
                assert response.status_code == 422, (current, target, response.text)
                body = response.json()
                assert body["reason"] == "invalid_transition"
                assert body["allowed_to"] == sorted(STATUS_TRANSITIONS[current] - banned)
                assert (await _finding(client, finding.id)).status == current
            seen += 1
    assert seen == len(STATUSES) ** 2


@pytest.mark.parametrize("gate", ["sast", "secret_detection"])
async def test_no_gate_allows_suppressed(client: AsyncClient, gate: str) -> None:
    scene = await _scene(client, secrets=gate == "secret_detection")
    finding = (await _findings(client, scene.project_id, gate))[0]

    admin = await patch_status(
        client, scene.admin, scene, finding.id, status="suppressed", justification=REASON
    )

    assert admin.status_code == 422, admin.text
    assert admin.json()["reason"] == "invalid_transition"
    assert "exception" in admin.json()["detail"]
    assert (await _finding(client, finding.id)).status == "new"


async def test_the_grade_holds_on_its_own_when_a_ban_is_lifted(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rule 8: the ban hides the grade check. Lifted, ``suppressed`` is still a
    Team Admin's, and a developer hears 403 before the transition."""
    from services import security_finding_transition as rules

    monkeypatch.setitem(rules.GATE_FORBIDDEN_TARGETS, "sast", frozenset())
    scene = await _scene(client)
    first, second = (await _sast(client, scene))[:2]

    developer = await patch_status(
        client, scene.developer, scene, first.id, status="suppressed", justification=REASON
    )
    admin = await patch_status(
        client, scene.admin, scene, second.id, status="suppressed", justification=REASON
    )

    assert developer.status_code == 403, developer.text
    assert admin.status_code == 200, admin.text
    assert (await _finding(client, first.id)).status == "new"


@pytest.mark.parametrize("target", ["exploitable", "not_affected", "false_positive"])
async def test_a_vex_target_needs_a_reason(client: AsyncClient, target: str) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")

    thin = await patch_status(
        client, scene.developer, scene, finding.id, status=target, justification="short"
    )
    enough = await patch_status(
        client, scene.developer, scene, finding.id, status=target, justification=REASON
    )

    assert thin.status_code == 422, thin.text
    assert thin.json()["reason"] == "justification_required"
    assert enough.status_code == 200, enough.text
    assert enough.json()["analysis_justification"] == REASON


async def test_the_resolution_follows_the_person(client: AsyncClient) -> None:
    """``fixed`` records the resolution; reopening clears it."""
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    token = (await _finding(client, finding.id)).verdict_changed_at

    fixed = await patch_status(client, scene.developer, scene, finding.id, status="fixed")
    row = await _finding(client, finding.id)
    assert fixed.status_code == 200, fixed.text
    assert row.status == "fixed" and row.resolved_at is not None
    assert row.resolution_context is None
    assert row.analyst_user_id == scene.developer.id
    # A person's change moves the finding's token (2b-10e, 2b-10d guard).
    assert row.verdict_changed_at > token

    reopened = await patch_status(client, scene.developer, scene, finding.id, status="analyzing")
    row = await _finding(client, finding.id)
    assert reopened.status_code == 200, reopened.text
    assert (row.status, row.resolved_at, row.resolution_context) == ("analyzing", None, None)


async def test_no_op_changes_nothing_and_writes_no_audit(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    response = await patch_status(client, scene.developer, scene, finding.id, status="new")

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "new"
    assert await _audits(client, finding.id) == []


# ---------------------------------------------------------------------------
# Secrets: fixed needs the revocation confirmation
# ---------------------------------------------------------------------------


async def test_a_secret_is_fixed_only_with_a_confirmed_revocation(client: AsyncClient) -> None:
    scene = await _scene(client, secrets=True)
    secret = (await _findings(client, scene.project_id, "secret_detection"))[0]
    await _set(client, secret.id, status="analyzing")

    unconfirmed = await patch_status(
        client, scene.developer, scene, secret.id, status="fixed", justification=REVOKED
    )
    unexplained = await patch_status(
        client, scene.developer, scene, secret.id, status="fixed", revocation_confirmed=True
    )
    confirmed = await patch_status(
        client,
        scene.developer,
        scene,
        secret.id,
        status="fixed",
        justification=REVOKED,
        revocation_confirmed=True,
    )

    for refused in (unconfirmed, unexplained):
        assert refused.status_code == 422, refused.text
        assert refused.json()["reason"] == "revocation_required"
    assert confirmed.status_code == 200, confirmed.text
    row = await _finding(client, secret.id)
    assert row.status == "fixed"
    assert row.revocation_confirmed_by_user_id == scene.developer.id
    assert row.revocation_confirmed_at is not None
    assert row.revocation_note == REVOKED
    assert confirmed.json()["revocation_note"] == REVOKED

    # Leaving ``fixed`` takes the confirmation with it; the audit row keeps it.
    await patch_status(client, scene.developer, scene, secret.id, status="analyzing")
    row = await _finding(client, secret.id)
    assert (row.revocation_confirmed_at, row.revocation_note) == (None, None)
    audits = await _audits(client, secret.id)
    assert audits[-1].diff["previous"]["revocation_confirmed_by_user_id"] == str(scene.developer.id)
    assert audits[-1].diff["previous"]["revocation_note"] == REVOKED


async def test_a_finding_that_is_not_a_secret_ignores_the_confirmation(
    client: AsyncClient,
) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")

    response = await patch_status(
        client, scene.developer, scene, finding.id, status="fixed", revocation_confirmed=True
    )

    assert response.status_code == 200, response.text
    row = await _finding(client, finding.id)
    assert (row.status, row.revocation_confirmed_at) == ("fixed", None)


# ---------------------------------------------------------------------------
# approval_required_statuses: a request instead, applied on approval
# ---------------------------------------------------------------------------


async def test_a_two_person_status_opens_a_request_and_the_approval_applies_it(
    client: AsyncClient,
) -> None:
    from models import TransitionApproval

    scene = await _scene(client, policy=["false_positive"])
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")

    asked = await patch_status(
        client, scene.developer, scene, finding.id, status="false_positive", justification=REASON
    )
    assert asked.status_code == 202, asked.text
    request = asked.json()
    assert (request["subject_kind"], request["security_finding_id"]) == (
        "security_finding",
        str(finding.id),
    )
    assert (await _finding(client, finding.id)).status == "analyzing"
    assert await _audits(client, finding.id) == []

    approved = await client.post(
        f"/v1/transition-approvals/{request['id']}/decision",
        headers=_auth(scene.admin),
        json={"approve": True, "note": "agreed"},
    )
    assert approved.status_code == 200, approved.text
    row = await _finding(client, finding.id)
    assert (row.status, row.analysis_justification) == ("false_positive", REASON)
    assert row.analyst_user_id == scene.admin.id
    async with _factory(client)() as s:
        approval = await s.get(TransitionApproval, uuid.UUID(request["id"]))
    assert approval is not None
    assert (approval.state, approval.applied_at is not None) == ("approved", True)
    audits = await _audits(client, finding.id)
    assert len(audits) == 1
    assert audits[0].actor_user_id == scene.admin.id
    assert audits[0].group_id == scene.group_id
    assert audits[0].diff["approval_id"] == request["id"]
    assert (audits[0].diff["previous"]["status"], audits[0].diff["status"]) == (
        "analyzing",
        "false_positive",
    )


async def test_the_asker_cannot_approve_their_own_request(client: AsyncClient) -> None:
    scene = await _scene(client, policy=["false_positive"])
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    asked = await patch_status(
        client, scene.admin, scene, finding.id, status="false_positive", justification=REASON
    )

    own = await client.post(
        f"/v1/transition-approvals/{asked.json()['id']}/decision",
        headers=_auth(scene.admin),
        json={"approve": True},
    )

    assert own.status_code == 403, own.text
    assert own.json()["reason"] == "self_decision"
    assert (await _finding(client, finding.id)).status == "analyzing"


async def test_a_request_needs_a_reason_and_the_policy_is_read_per_status(
    client: AsyncClient,
) -> None:
    scene = await _scene(client, policy=["false_positive"])
    first, second = (await _sast(client, scene))[:2]

    thin = await patch_status(client, scene.developer, scene, first.id, status="fixed")
    direct = await patch_status(client, scene.developer, scene, second.id, status="analyzing")
    await _set(client, first.id, status="analyzing")
    no_reason = await patch_status(
        client, scene.developer, scene, first.id, status="false_positive"
    )

    # ``fixed`` is not in the policy: it is the matrix that refuses new -> fixed.
    assert thin.status_code == 422 and thin.json()["reason"] == "invalid_transition"
    assert direct.status_code == 200, direct.text
    assert no_reason.status_code == 422, no_reason.text
    assert no_reason.json()["reason"] == "justification_required"


async def test_a_secret_fixed_through_two_people_keeps_the_askers_confirmation(
    client: AsyncClient,
) -> None:
    scene = await _scene(client, secrets=True, policy=["fixed"])
    secret = (await _findings(client, scene.project_id, "secret_detection"))[0]
    await _set(client, secret.id, status="analyzing")

    unconfirmed = await patch_status(
        client, scene.developer, scene, secret.id, status="fixed", justification=REVOKED
    )
    asked = await patch_status(
        client,
        scene.developer,
        scene,
        secret.id,
        status="fixed",
        justification=REVOKED,
        revocation_confirmed=True,
    )
    assert unconfirmed.status_code == 422, unconfirmed.text
    assert unconfirmed.json()["reason"] == "revocation_required"
    assert asked.status_code == 202, asked.text

    approved = await client.post(
        f"/v1/transition-approvals/{asked.json()['id']}/decision",
        headers=_auth(scene.admin),
        json={"approve": True},
    )
    assert approved.status_code == 200, approved.text
    row = await _finding(client, secret.id)
    assert row.status == "fixed" and row.resolved_at is not None
    assert row.revocation_confirmed_by_user_id == scene.developer.id
    assert row.revocation_note == REVOKED
    assert row.analyst_user_id == scene.admin.id


async def test_a_request_opened_on_the_approvals_route_is_held_to_the_same_rules(
    client: AsyncClient,
) -> None:
    scene = await _scene(client, secrets=True, policy=["fixed", "suppressed"])
    secret = (await _findings(client, scene.project_id, "secret_detection"))[0]
    await _set(client, secret.id, status="analyzing")
    body = {"security_finding_id": str(secret.id), "justification": REVOKED}

    banned = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.admin),
        json={**body, "target_status": "suppressed"},
    )
    unconfirmed = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.admin),
        json={**body, "target_status": "fixed"},
    )
    confirmed = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.admin),
        json={**body, "target_status": "fixed", "revocation_confirmed": True},
    )

    # No ``reason`` token on this route (its tokens are a shared vocabulary);
    # the detail says which rule refused.
    assert banned.status_code == 422, banned.text
    assert "exception instead" in banned.json()["detail"]
    assert unconfirmed.status_code == 422, unconfirmed.text
    assert "revoked" in unconfirmed.json()["detail"]
    assert confirmed.status_code == 201, confirmed.text


async def test_an_approval_of_a_finding_that_moved_away_is_refused(client: AsyncClient) -> None:
    scene = await _scene(client, policy=["false_positive"])
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    asked = await patch_status(
        client, scene.developer, scene, finding.id, status="false_positive", justification=REASON
    )
    # A person fixed it meanwhile: fixed -> false_positive is not in the matrix.
    await patch_status(client, scene.developer2, scene, finding.id, status="fixed")

    approved = await client.post(
        f"/v1/transition-approvals/{asked.json()['id']}/decision",
        headers=_auth(scene.admin),
        json={"approve": True},
    )

    assert approved.status_code == 422, approved.text
    assert approved.json()["allowed_to"] == ["analyzing"]
    assert (await _finding(client, finding.id)).status == "fixed"


async def test_a_bulk_to_a_two_person_status_is_refused_whole(client: AsyncClient) -> None:
    scene = await _scene(client, policy=["false_positive"])
    rows = await _sast(client, scene)

    response = await bulk(
        client,
        scene.admin,
        scene,
        finding_ids=[str(r.id) for r in rows],
        target_status="false_positive",
        justification=REASON,
    )

    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "approval_required"


# ---------------------------------------------------------------------------
# Bulk
# ---------------------------------------------------------------------------


async def test_a_bulk_reports_every_row_and_commits_the_good_ones(client: AsyncClient) -> None:
    scene = await _scene(client)
    rows = await _sast(client, scene)
    await upload(scene, fx.SEMGREP_SHIFT, gate="sast", hours=1, ref="pr-9", reasons=PR)
    pr_only = [r for r in await _findings(client, scene.project_id, "sast") if r.status is None]
    assert pr_only
    await _set(client, rows[1].id, status="analyzing")
    await _set(client, rows[2].id, status="fixed", resolved_at=datetime.now(tz=UTC))
    missing = uuid.uuid4()
    ids = [rows[0].id, rows[0].id, rows[1].id, rows[2].id, pr_only[0].id, missing]

    response = await bulk(
        client,
        scene.developer,
        scene,
        finding_ids=[str(i) for i in ids],
        target_status="analyzing",
    )

    assert response.status_code == 200, response.text
    body = response.json()
    outcome = {r["finding_id"]: (r["status_code"], r["error"]) for r in body["results"]}
    assert [r["finding_id"] for r in body["results"]] == [str(i) for i in dict.fromkeys(ids)]
    assert outcome == {
        str(rows[0].id): (200, None),
        str(rows[1].id): (200, "already_at_target"),
        str(rows[2].id): (200, None),
        str(pr_only[0].id): (409, "no_status"),
        str(missing): (404, "not_found"),
    }
    assert (body["total"], body["succeeded"], body["failed"]) == (5, 3, 2)
    assert (await _finding(client, rows[0].id)).status == "analyzing"
    assert (await _finding(client, rows[2].id)).resolved_at is None
    # One audit row per changed finding, none for the rest (R13).
    assert [len(await _audits(client, r)) for r in (rows[0].id, rows[1].id, rows[2].id)] == [
        1,
        0,
        1,
    ]


async def test_a_bulk_refuses_per_row_what_the_matrix_refuses(client: AsyncClient) -> None:
    scene = await _scene(client)
    rows = await _sast(client, scene)
    await _set(client, rows[0].id, status="analyzing")

    response = await bulk(
        client,
        scene.developer,
        scene,
        finding_ids=[str(rows[0].id), str(rows[1].id)],
        target_status="not_affected",
        justification=REASON,
    )

    results = {r["finding_id"]: r for r in response.json()["results"]}
    assert results[str(rows[0].id)]["status_code"] == 200
    refused = results[str(rows[1].id)]
    assert (refused["status_code"], refused["error"]) == (422, "invalid_transition")
    assert refused["allowed_to"] == ["analyzing"]


async def test_a_bulk_envelope_needs_a_reason_and_a_selection(client: AsyncClient) -> None:
    scene = await _scene(client)
    rows = await _sast(client, scene)

    thin = await bulk(
        client,
        scene.developer,
        scene,
        finding_ids=[str(rows[0].id)],
        target_status="not_affected",
    )
    both = await bulk(
        client,
        scene.developer,
        scene,
        finding_ids=[str(rows[0].id)],
        secret_location={"rule_id": "r", "location_uri": "a", "ref": "main"},
        target_status="analyzing",
    )
    too_many = await bulk(
        client,
        scene.developer,
        scene,
        finding_ids=[str(uuid.uuid4()) for _ in range(201)],
        target_status="analyzing",
    )

    assert thin.status_code == 422 and thin.json()["reason"] == "justification_required"
    assert both.status_code == 422
    assert too_many.status_code == 422


async def test_secrets_are_closed_by_rule_location_and_ref(client: AsyncClient) -> None:
    scene = await _scene(client, secrets=True)
    secrets = await _findings(client, scene.project_id, "secret_detection")
    assert {(s.rule_id, s.location_uri) for s in secrets} == {(SECRET_RULE, SECRET_PATH)}
    selection = {"rule_id": SECRET_RULE, "location_uri": SECRET_PATH, "ref": "refs/heads/main"}
    # The matrix holds here too: ``new`` reaches ``fixed`` through ``analyzing``.
    triage = await bulk(
        client, scene.developer, scene, secret_location=selection, target_status="analyzing"
    )
    assert triage.json()["succeeded"] == 2, triage.text

    unconfirmed = await bulk(
        client,
        scene.developer,
        scene,
        secret_location=selection,
        target_status="fixed",
        justification=REVOKED,
    )
    confirmed = await bulk(
        client,
        scene.developer,
        scene,
        secret_location=selection,
        target_status="fixed",
        justification=REVOKED,
        revocation_confirmed=True,
    )

    assert {r["error"] for r in unconfirmed.json()["results"]} == {"revocation_required"}
    body = confirmed.json()
    assert (body["total"], body["succeeded"]) == (2, 2), body
    fixed = {r["finding_id"] for r in body["results"]}
    after = await _findings(client, scene.project_id, "secret_detection")
    assert {str(s.id) for s in after if s.status == "fixed"} == fixed
    assert all(s.revocation_note == REVOKED for s in after if s.status == "fixed")
    # The two seen only on the pull request branch are untouched.
    untouched = [s for s in after if s.status == "new"]
    assert len(untouched) == 2
    # One audit row per finding per change (triage, then fixed), none for the
    # refused call and none for the findings the selection left out (R13).
    counts = {s.id: len(await _audits(client, s.id)) for s in after}
    assert sorted(counts.values()) == [0, 0, 2, 2]
    assert {counts[s.id] for s in untouched} == {0}


async def test_a_secret_selection_is_bounded_and_checks_its_ref(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import security_finding_write_service as writes

    scene = await _scene(client, secrets=True)
    selection = {"rule_id": SECRET_RULE, "location_uri": SECRET_PATH, "ref": "main"}
    bad_ref = await bulk(
        client,
        scene.developer,
        scene,
        secret_location={**selection, "ref": "../x"},
        target_status="analyzing",
    )
    nothing = await bulk(
        client,
        scene.developer,
        scene,
        secret_location={**selection, "ref": "pr-404"},
        target_status="analyzing",
    )
    monkeypatch.setattr(writes, "BULK_MAX", 1)
    too_large = await bulk(
        client, scene.developer, scene, secret_location=selection, target_status="analyzing"
    )

    assert bad_ref.status_code == 422, bad_ref.text
    assert nothing.status_code == 200 and nothing.json()["total"] == 0
    assert too_large.status_code == 422
    assert too_large.json()["reason"] == "selection_too_large"


async def test_a_bulk_runs_the_same_statements_whatever_its_size(client: AsyncClient) -> None:
    from core.db import _ensure_state

    scene = await _scene(client)
    rows = await _sast(client, scene)
    engine = _ensure_state(client._transport.app).kw["bind"]  # type: ignore[attr-defined]
    counts: list[int] = []

    def count(*_: Any) -> None:
        counts[-1] += 1

    sa.event.listen(engine.sync_engine, "before_cursor_execute", count)
    try:
        for chosen, target in ((rows[:1], "analyzing"), (rows[1:], "analyzing")):
            counts.append(0)
            response = await bulk(
                client,
                scene.developer,
                scene,
                finding_ids=[str(r.id) for r in chosen],
                target_status=target,
            )
            assert response.status_code == 200, response.text
    finally:
        sa.event.remove(engine.sync_engine, "before_cursor_execute", count)
    assert counts[0] == counts[1], counts


# ---------------------------------------------------------------------------
# Concurrency: the judgment lock and FOR UPDATE, each on its own (rule 8)
# ---------------------------------------------------------------------------


async def test_two_transitions_at_once_one_wins(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    first, second = await asyncio.gather(
        patch_status(
            client,
            scene.developer,
            scene,
            finding.id,
            status="analyzing",
            expected_status="new",
        ),
        patch_status(
            client,
            scene.developer2,
            scene,
            finding.id,
            status="analyzing",
            expected_status="new",
        ),
    )

    assert sorted([first.status_code, second.status_code]) == [200, 409]
    loser = first if first.status_code == 409 else second
    assert loser.json()["reason"] == "status_changed"
    assert loser.json()["current_status"] == "analyzing"
    assert len(await _audits(client, finding.id)) == 1


async def _hold_then(
    client: AsyncClient, scene: Scene, finding_id: uuid.UUID, *, lock: bool, row_lock: bool
) -> Response:
    """Hold the lock and/or the row, move the finding meanwhile, commit; the
    request started during the hold must see the move."""
    from models import SecurityFinding
    from services.security_check_ingest_service import acquire_judgment_lock_async

    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            if lock:
                await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            if row_lock:
                await s.execute(
                    sa.select(SecurityFinding.id)
                    .where(SecurityFinding.id == finding_id)
                    .with_for_update()
                )
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(SecurityFinding)
                .where(SecurityFinding.id == finding_id)
                .values(status="exploitable")
            )
            await s.commit()

    async def changer() -> Response:
        await ready.wait()
        return await patch_status(
            client,
            scene.developer,
            scene,
            finding_id,
            status="analyzing",
            expected_status="new",
        )

    _, response = await asyncio.gather(holder(), changer())
    return response


async def test_a_transition_waits_for_the_judgment_lock(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    response = await _hold_then(client, scene, finding.id, lock=True, row_lock=False)
    assert response.status_code == 409, response.text
    assert response.json()["current_status"] == "exploitable"


async def test_a_transition_reads_the_finding_for_update(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    response = await _hold_then(client, scene, finding.id, lock=False, row_lock=True)
    assert response.status_code == 409, response.text
    assert response.json()["current_status"] == "exploitable"


async def test_a_lock_held_too_long_answers_busy(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import security_finding_write_service as writes
    from services.security_check_ingest_service import acquire_judgment_lock_async

    monkeypatch.setattr(writes, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    ready = asyncio.Event()
    released = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            ready.set()
            await asyncio.sleep(1.6)
            await s.rollback()
            released.set()

    async def changer() -> tuple[Response, bool]:
        await ready.wait()
        answer = await patch_status(client, scene.developer, scene, finding.id, status="analyzing")
        return answer, released.is_set()

    _, (response, after_release) = await asyncio.gather(holder(), changer())
    assert response.status_code == 503, response.text
    # The lock wait itself gave up (``lock_timeout``); the deadline check after
    # each lock would also answer 503, but only once the holder let go.
    assert not after_release
    assert response.headers["Retry-After"] == "5"
    assert response.json()["reason"] == "subject_busy"
    assert (await _finding(client, finding.id)).status == "new"


async def _dropped_by_shift(client: AsyncClient, scene: Scene) -> set[str]:
    """Fingerprints the line-shift output drops from the base one, learned on
    the scene's other project through the same ingest path."""
    other = scene.other_project_id
    await upload(scene, fx.SEMGREP, gate="sast", hours=0, project_id=other)
    await upload(scene, fx.SEMGREP_SHIFT, gate="sast", hours=1, project_id=other)
    return {r.fingerprint for r in await _findings(client, other, "sast") if r.status == "fixed"}


async def test_a_transition_racing_an_upload_is_judged_after_it(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The person's change holds the judgment lock while it writes; the upload
    that drops the finding waits for it and judges the status the person left:
    the verdict stands and only the resolution is recorded (R5, R10)."""
    from services import security_finding_write_service as writes

    scene = await _scene(client)
    dropped = await _dropped_by_shift(client, scene)
    assert len(dropped) == 2
    target = next(r for r in await _sast(client, scene) if r.fingerprint in dropped)
    await _set(client, target.id, status="analyzing")
    order: list[str] = []
    inside = asyncio.Event()
    original = writes.write_transitions

    async def slow_write(*args: Any, **kwargs: Any) -> int:
        inside.set()
        await asyncio.sleep(0.8)
        order.append("person")
        return await original(*args, **kwargs)

    monkeypatch.setattr(writes, "write_transitions", slow_write)

    async def uploader() -> None:
        await inside.wait()
        await upload(scene, fx.SEMGREP_SHIFT, gate="sast", hours=1)
        order.append("upload")

    answer, _ = await asyncio.gather(
        patch_status(
            client, scene.admin, scene, target.id, status="not_affected", justification=REASON
        ),
        uploader(),
    )

    assert answer.status_code == 200, answer.text
    assert order == ["person", "upload"]
    row = await _finding(client, target.id)
    assert row.status == "not_affected"
    assert row.resolved_at is not None


# ---------------------------------------------------------------------------
# Lifecycle against the ingest (R10)
# ---------------------------------------------------------------------------


async def test_a_fix_the_next_baseline_still_shows_is_reopened(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    fixed = await patch_status(client, scene.developer, scene, finding.id, status="fixed")
    assert fixed.status_code == 200, fixed.text

    await upload(scene, fx.SEMGREP, gate="sast", hours=1)

    row = await _finding(client, finding.id)
    assert (row.status, row.reopened_count, row.resolved_at) == ("new", 1, None)
    # The person's change is on record (the ingest writes its own, actorless).
    assert len(await _audits(client, finding.id)) == 1


async def test_a_revoked_secret_seen_again_is_not_reopened(client: AsyncClient) -> None:
    from models import SecurityCheckResult

    scene = await _scene(client, secrets=True)
    async with _factory(client)() as s:
        on_main = set(
            (
                await s.execute(
                    sa.select(SecurityCheckResult.finding_id).where(
                        SecurityCheckResult.run_id == scene.runs["secret"]
                    )
                )
            ).scalars()
        )
    secret = next(
        f for f in await _findings(client, scene.project_id, "secret_detection") if f.id in on_main
    )
    await _set(client, secret.id, status="analyzing")
    fixed = await patch_status(
        client,
        scene.developer,
        scene,
        secret.id,
        status="fixed",
        justification=REVOKED,
        revocation_confirmed=True,
    )
    assert fixed.status_code == 200, fixed.text

    await upload(scene, fx.GITLEAKS_SQUASH, gate="secret_detection", hours=3)

    row = await _finding(client, secret.id)
    assert (row.status, row.reopened_count) == ("fixed", 0)
    assert row.revocation_confirmed_at is not None


# ---------------------------------------------------------------------------
# Assignment and ticket
# ---------------------------------------------------------------------------


async def test_the_assignee_must_be_able_to_pick_the_work_up(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    stranger = await assign(
        client, scene.developer, scene, finding.id, assignee_user_id=str(scene.outsider.id)
    )
    member = await assign(
        client, scene.developer, scene, finding.id, assignee_user_id=str(scene.developer2.id)
    )
    assert stranger.status_code == 422, stranger.text
    assert stranger.json()["reason"] == "assignee_not_assignable"
    assert member.status_code == 200, member.text
    assert member.json()["assignee_user_id"] == str(scene.developer2.id)

    cleared = await assign(client, scene.developer, scene, finding.id, assignee_user_id=None)
    assert cleared.status_code == 200 and cleared.json()["assignee_user_id"] is None
    assert [a.diff["reason"] for a in await _audits(client, finding.id)] == [
        "security_finding_assignment_changed"
    ] * 2


async def test_the_assignee_group_is_the_projects_group_now(client: AsyncClient) -> None:
    from models import Project

    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    async with _factory(client)() as s:
        await s.execute(
            sa.update(Project)
            .where(Project.id == scene.project_id)
            .values(group_id=scene.other_group_id)
        )
        await s.commit()

    # The outsider administers the group the project is in now.
    old_member = await assign(
        client, scene.outsider, scene, finding.id, assignee_user_id=str(scene.developer2.id)
    )
    new_member = await assign(
        client, scene.outsider, scene, finding.id, assignee_user_id=str(scene.outsider.id)
    )
    assert old_member.status_code == 422, old_member.text
    assert new_member.status_code == 200, new_member.text


async def test_an_assignment_body_is_checked(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    empty = await assign(client, scene.developer, scene, finding.id)
    script = await assign(client, scene.developer, scene, finding.id, ticket_url="javascript:x")
    creds = await assign(
        client,
        scene.developer,
        scene,
        finding.id,
        ticket_url="https://user:pw@tracker.example.com/browse/SEC-1",
    )
    due = await assign(client, scene.developer, scene, finding.id, due_on="2027-01-01")

    assert empty.json()["reason"] == "no_fields"
    assert script.json()["reason"] == "invalid_ticket_url"
    assert creds.json()["reason"] == "invalid_ticket_url"
    assert due.status_code == 422
    assert await _audits(client, finding.id) == []


async def test_a_new_ticket_forgets_the_old_ticket_check(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(
        client,
        finding.id,
        ticket_url="https://tracker.example.com/browse/SEC-1",
        ticket_status="Done",
        ticket_resolved=True,
        ticket_checked_at=datetime.now(tz=UTC),
    )

    same = await assign(
        client,
        scene.developer,
        scene,
        finding.id,
        ticket_url="https://tracker.example.com/browse/SEC-1",
    )
    moved = await assign(
        client,
        scene.developer,
        scene,
        finding.id,
        ticket_url="https://tracker.example.com/browse/SEC-2",
    )

    assert same.status_code == 200 and same.json()["ticket_status"] == "Done"
    assert moved.status_code == 200
    assert (moved.json()["ticket_status"], moved.json()["ticket_resolved"]) == (None, None)
    assert len(await _audits(client, finding.id)) == 1


async def test_audit_rows_redact_a_ticket_url_on_both_sides(client: AsyncClient) -> None:
    """A credential written before the URL check existed is not copied into
    the immutable audit log, neither as the old value nor the new."""
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    token = "-".join(("tok", "en", "1234567890"))
    await _set(client, finding.id, ticket_url=f"https://bot:{token}@tracker.example.com/SEC-1")

    response = await assign(
        client,
        scene.developer,
        scene,
        finding.id,
        ticket_url="https://tracker.example.com/browse/SEC-2",
    )

    assert response.status_code == 200, response.text
    (audit,) = await _audits(client, finding.id)
    assert token not in str(audit.diff)
    assert "tracker.example.com" in audit.diff["previous"]["ticket_url"]


async def test_a_ticket_check_records_the_answer(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.ticket_status_service import TicketCheck

    scene = await _scene(client)
    finding, other = (await _sast(client, scene))[:2]
    await _set(client, finding.id, ticket_url="https://tracker.example.com/browse/SEC-1")
    asked: list[dict[str, Any]] = []

    async def fake(session: Any, **kwargs: Any) -> TicketCheck:
        asked.append(kwargs)
        return TicketCheck("Done", True, None)

    monkeypatch.setattr("services.security_finding_write_service.check_ticket", fake)

    none = await refresh(client, scene.developer, scene, other.id)
    done = await refresh(client, scene.developer, scene, finding.id)

    assert none.status_code == 422 and none.json()["reason"] == "no_ticket"
    assert done.status_code == 200, done.text
    assert (done.json()["ticket_status"], done.json()["ticket_resolved"]) == ("Done", True)
    assert asked[0]["organization_id"] == scene.org_id
    row = await _finding(client, finding.id)
    assert (row.ticket_status, row.ticket_check_error) == ("Done", None)
    (audit,) = await _audits(client, finding.id)
    assert audit.diff["reason"] == "security_finding_ticket_checked"


async def test_a_ticket_check_goes_through_the_outbound_guard(client: AsyncClient) -> None:
    """The SCA check is reused: a link-local address is refused before any
    call, the refusal is the answer, and a known status stays."""
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(
        client,
        finding.id,
        ticket_url="http://169.254.169.254/browse/SEC-1",
        ticket_status="In Progress",
    )

    response = await refresh(client, scene.developer, scene, finding.id)

    assert response.status_code == 200, response.text
    body = response.json()
    assert "not reachable" in body["ticket_check_error"]
    assert body["ticket_status"] == "In Progress"


async def test_a_ticket_changed_during_the_check_keeps_no_answer(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.ticket_status_service import TicketCheck

    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, ticket_url="https://tracker.example.com/browse/SEC-1")

    async def moving(session: Any, **kwargs: Any) -> TicketCheck:
        await _set(client, finding.id, ticket_url="https://tracker.example.com/browse/SEC-9")
        return TicketCheck("Done", True, None)

    monkeypatch.setattr("services.security_finding_write_service.check_ticket", moving)

    response = await refresh(client, scene.developer, scene, finding.id)

    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "ticket_changed"
    assert (await _finding(client, finding.id)).ticket_status is None


# ---------------------------------------------------------------------------
# Rate limit
# ---------------------------------------------------------------------------


async def test_changes_are_limited_per_person(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One budget per person across every finding and every findings-layer
    change, approval requests and decisions included: a plain per-route limit
    keys on the path, which carries the finding id, and gives each finding
    its own budget."""
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "3/minute")
    scene = await _scene(client)
    first, second, third = (await _sast(client, scene))[:3]

    codes = [
        (await patch_status(client, scene.developer, scene, first.id, status="new")).status_code,
        (await assign(client, scene.developer, scene, second.id, ticket_key="SEC-1")).status_code,
        (
            await client.post(
                "/v1/transition-approvals",
                headers=_auth(scene.developer),
                json={
                    "security_finding_id": str(third.id),
                    "target_status": "analyzing",
                    "justification": REASON,
                },
            )
        ).status_code,
    ]
    limited = [
        await bulk(
            client, scene.developer, scene, finding_ids=[str(third.id)], target_status="new"
        ),
        await client.post(
            f"/v1/transition-approvals/{uuid.uuid4()}/decision",
            headers=_auth(scene.developer),
            json={"approve": True},
        ),
    ]
    other = await patch_status(client, scene.developer2, scene, first.id, status="new")

    assert codes[:2] == [200, 200] and codes[2] != 429, codes
    assert [r.status_code for r in limited] == [429, 429]
    assert other.status_code == 200


async def test_ticket_checks_share_one_budget_with_sca(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TICKET_STATUS_REFRESH_RATE_LIMIT", "2/minute")
    scene = await _scene(client)
    first, second = (await _sast(client, scene))[:2]

    findings = [
        (await refresh(client, scene.developer, scene, finding.id)).status_code
        for finding in (first, second)
    ]
    sca = await client.post(
        f"/v1/vulnerability_findings/{uuid.uuid4()}/ticket-status/refresh",
        headers=_auth(scene.developer),
    )

    assert findings == [422, 422]
    assert sca.status_code == 429, sca.text


async def test_the_documented_answers_hold_while_switched_off(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """docs-uat ``security-findings-bulk-401`` and ``-422`` run against a
    deployment with the setting off: authentication, then the body's form."""
    scene = await _scene(client)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    url = f"/v1/projects/{uuid.uuid4()}/findings:bulk-transition"

    anonymous = await client.post(url)
    no_body = await client.post(url, headers=_auth(scene.admin))

    assert anonymous.status_code == 401, anonymous.text
    assert no_body.status_code == 422, no_body.text


async def _while_locked(client: AsyncClient, scene: Scene, change: Any, request: Any) -> Response:
    """Start ``request`` while the judgment lock is held, run ``change`` (a
    committed write) during the wait, then release the lock."""
    from services.security_check_ingest_service import acquire_judgment_lock_async

    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.4)
            await change()
            await asyncio.sleep(0.2)
            await s.rollback()

    async def caller() -> Response:
        await ready.wait()
        answer: Response = await request()
        return answer

    _, response = await asyncio.gather(holder(), caller())
    return response


async def _project(client: AsyncClient, scene: Scene, **values: Any) -> None:
    from models import Project

    async with _factory(client)() as s:
        await s.execute(sa.update(Project).where(Project.id == scene.project_id).values(**values))
        await s.commit()


async def test_a_project_moved_during_the_wait_is_authorized_again(client: AsyncClient) -> None:
    """The developer's group lost the project while the change waited for the
    lock: the change is refused as if the project were never theirs."""
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    response = await _while_locked(
        client,
        scene,
        lambda: _project(client, scene, group_id=scene.other_group_id),
        lambda: patch_status(client, scene.developer, scene, finding.id, status="analyzing"),
    )

    assert response.status_code == 404, response.text
    assert response.json()["title"] == "Project Not Found"
    assert (await _finding(client, finding.id)).status == "new"


async def test_a_project_archived_during_the_wait_refuses(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    response = await _while_locked(
        client,
        scene,
        lambda: _project(client, scene, archived_at=datetime.now(tz=UTC)),
        lambda: patch_status(client, scene.developer, scene, finding.id, status="analyzing"),
    )

    assert response.status_code == 409, response.text
    assert (await _finding(client, finding.id)).status == "new"


async def test_an_archived_project_is_refused_before_any_outbound_call(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, ticket_url="https://tracker.example.com/browse/SEC-1")
    await _project(client, scene, archived_at=datetime.now(tz=UTC))
    calls: list[Any] = []

    async def fake(session: Any, **kwargs: Any) -> Any:
        calls.append(kwargs)
        raise AssertionError("no outbound call for an archived project")

    monkeypatch.setattr("services.security_finding_write_service.check_ticket", fake)

    response = await refresh(client, scene.developer, scene, finding.id)

    assert response.status_code == 409, response.text
    assert calls == []


async def test_an_archived_project_opens_no_approval_request(client: AsyncClient) -> None:
    scene = await _scene(client, policy=["false_positive"])
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    await _project(client, scene, archived_at=datetime.now(tz=UTC))

    response = await patch_status(
        client, scene.developer, scene, finding.id, status="false_positive", justification=REASON
    )

    assert response.status_code == 409, response.text
    assert response.json()["type"].endswith("/security-check-project-archived")


async def test_the_grade_is_answered_before_an_archived_project(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rule 1 for the grade: with the ban lifted, a developer asking for
    ``suppressed`` on an archived project hears 403, not the 409."""
    from services import security_finding_transition as rules

    monkeypatch.setitem(rules.GATE_FORBIDDEN_TARGETS, "sast", frozenset())
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _project(client, scene, archived_at=datetime.now(tz=UTC))

    response = await patch_status(
        client, scene.developer, scene, finding.id, status="suppressed", justification=REASON
    )

    assert response.status_code == 403, response.text


# ---------------------------------------------------------------------------
# Security review of 2a-09
# ---------------------------------------------------------------------------


async def _add_policy(client: AsyncClient, scene: Scene, statuses: list[str]) -> None:
    from models import GatePolicy

    async with _factory(client)() as s:
        s.add(
            GatePolicy(
                organization_id=scene.org_id, team_id=None, approval_required_statuses=statuses
            )
        )
        await s.commit()


async def test_a_policy_added_during_the_wait_turns_the_change_into_a_request(
    client: AsyncClient,
) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")

    response = await _while_locked(
        client,
        scene,
        lambda: _add_policy(client, scene, ["false_positive"]),
        lambda: patch_status(
            client,
            scene.developer,
            scene,
            finding.id,
            status="false_positive",
            justification=REASON,
        ),
    )

    assert response.status_code == 202, response.text
    assert response.json()["security_finding_id"] == str(finding.id)
    assert (await _finding(client, finding.id)).status == "analyzing"
    assert await _audits(client, finding.id) == []


async def test_a_policy_added_during_the_wait_refuses_the_bulk(client: AsyncClient) -> None:
    scene = await _scene(client)
    rows = await _sast(client, scene)
    for row in rows:
        await _set(client, row.id, status="analyzing")

    response = await _while_locked(
        client,
        scene,
        lambda: _add_policy(client, scene, ["false_positive"]),
        lambda: bulk(
            client,
            scene.developer,
            scene,
            finding_ids=[str(r.id) for r in rows],
            target_status="false_positive",
            justification=REASON,
        ),
    )

    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "approval_required"
    assert {(await _finding(client, r.id)).status for r in rows} == {"analyzing"}


async def test_a_bulk_over_two_gates_waits_once_in_total(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ``sast`` lock is held 0.8 s and the secret one 1.5 s, against a 1 s
    budget. Timed per lock the bulk would get both (0.8 s, then 0.7 s more);
    one deadline for the whole write answers busy."""
    from services import security_finding_write_service as writes
    from services.security_check_ingest_service import acquire_judgment_lock_async

    monkeypatch.setattr(writes, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene = await _scene(client, secrets=True)
    sast = (await _sast(client, scene))[0]
    secret = (await _findings(client, scene.project_id, "secret_detection"))[0]
    held = asyncio.Event()
    ready: list[str] = []
    released: set[str] = set()

    async def holder(gate: str, seconds: float) -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, gate, timeout_seconds=30)
            ready.append(gate)
            if len(ready) == 2:
                held.set()
            await asyncio.sleep(seconds)
            await s.rollback()
            released.add(gate)

    async def caller() -> tuple[Response, set[str]]:
        await held.wait()
        answer = await bulk(
            client,
            scene.developer,
            scene,
            finding_ids=[str(sast.id), str(secret.id)],
            target_status="analyzing",
        )
        return answer, set(released)

    *_, (response, gone) = await asyncio.gather(
        holder("sast", 0.8), holder("secret_detection", 1.5), caller()
    )

    assert response.status_code == 503, response.text
    # Given up while the secret lock was still held, not after it.
    assert "secret_detection" not in gone
    assert {(await _finding(client, f.id)).status for f in (sast, secret)} == {"new"}


async def test_a_bulk_naming_no_finding_of_the_project_locks_nothing(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the project row held exclusively, a bulk whose ids are all
    elsewhere still answers at once: it has nothing to lock."""
    from models import Project
    from services import security_finding_write_service as writes

    monkeypatch.setattr(writes, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene = await _scene(client)
    await upload(scene, fx.SEMGREP, gate="sast", hours=0, project_id=scene.other_project_id)
    foreign = (await _findings(client, scene.other_project_id, "sast"))[0]
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await s.execute(
                sa.select(Project.id).where(Project.id == scene.project_id).with_for_update()
            )
            ready.set()
            await asyncio.sleep(1.5)
            await s.rollback()

    async def caller() -> Response:
        await ready.wait()
        return await bulk(
            client,
            scene.developer,
            scene,
            finding_ids=[str(foreign.id), str(uuid.uuid4())],
            target_status="analyzing",
        )

    _, response = await asyncio.gather(holder(), caller())

    assert response.status_code == 200, response.text
    assert {r["status_code"] for r in response.json()["results"]} == {404}


async def test_a_bulk_leaves_another_projects_finding_alone(client: AsyncClient) -> None:
    scene = await _scene(client)
    rows = await _sast(client, scene)
    await upload(scene, fx.SEMGREP, gate="sast", hours=0, project_id=scene.other_project_id)
    foreign = (await _findings(client, scene.other_project_id, "sast"))[0]
    await _set(client, rows[1].id, status="analyzing")
    ids = [rows[0].id, foreign.id, rows[1].id, rows[2].id]

    response = await bulk(
        client, scene.developer, scene, finding_ids=[str(i) for i in ids], target_status="analyzing"
    )

    body = response.json()
    outcome = {r["finding_id"]: (r["status_code"], r["error"]) for r in body["results"]}
    assert outcome[str(foreign.id)] == (404, "not_found")
    # Indistinguishable from an id that names nothing: the answer does not say
    # the finding exists elsewhere.
    nowhere = await bulk(
        client,
        scene.developer,
        scene,
        finding_ids=[str(rows[0].id), str(uuid.uuid4())],
        target_status="analyzing",
    )
    foreign_row = next(r for r in body["results"] if r["finding_id"] == str(foreign.id))
    nowhere_row = nowhere.json()["results"][1]
    assert {k: v for k, v in foreign_row.items() if k != "finding_id"} == {
        k: v for k, v in nowhere_row.items() if k != "finding_id"
    }
    assert outcome[str(rows[1].id)] == (200, "already_at_target")
    assert (await _finding(client, foreign.id)).status == "new"
    assert await _audits(client, foreign.id) == []
    changed = [rows[0].id, rows[2].id]
    from models import AuditLog

    async with _factory(client)() as s:
        written = (
            await s.execute(
                sa.select(sa.func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.target_table == "security_findings",
                    AuditLog.target_id.in_([str(i) for i in ids]),
                    AuditLog.actor_user_id == scene.developer.id,
                )
            )
        ).scalar_one()
    assert written == len(changed)


async def test_a_secret_selection_stays_in_its_project(client: AsyncClient) -> None:
    scene = await _scene(client, secrets=True)
    await upload(
        scene,
        fx.GITLEAKS_SQUASH,
        gate="secret_detection",
        hours=2,
        project_id=scene.other_project_id,
    )
    foreign = await _findings(client, scene.other_project_id, "secret_detection")
    assert {(f.rule_id, f.location_uri) for f in foreign} == {(SECRET_RULE, SECRET_PATH)}
    selection = {"rule_id": SECRET_RULE, "location_uri": SECRET_PATH, "ref": "main"}

    response = await bulk(
        client, scene.developer, scene, secret_location=selection, target_status="analyzing"
    )

    assert response.status_code == 200, response.text
    chosen = {r["finding_id"] for r in response.json()["results"]}
    assert len(chosen) == 2
    assert not chosen & {str(f.id) for f in foreign}
    assert {
        f.status for f in await _findings(client, scene.other_project_id, "secret_detection")
    } == {"new"}


async def test_a_ticket_key_with_control_characters_is_refused(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding = (await _sast(client, scene))[0]

    response = await assign(client, scene.developer, scene, finding.id, ticket_key="SEC-1\nX")

    assert response.status_code == 422, response.text
    assert response.json()["reason"] == "invalid_ticket_key"
    assert (await _finding(client, finding.id)).ticket_key is None


async def _move_to(client: AsyncClient, scene: Scene, group_id: uuid.UUID) -> None:
    await _project(client, scene, group_id=group_id)


async def test_a_request_is_asked_with_the_role_in_the_subjects_group(
    client: AsyncClient,
) -> None:
    """A viewer of the finding's group who is a developer elsewhere passes the
    route's floor (the highest role anywhere) and must still be refused."""
    scene = await _scene(client, policy=["false_positive"])
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    async with _factory(client)() as s:
        await make_membership(
            s, user=scene.viewer, team=await _team(s, scene.other_group_id), role="developer"
        )
        await s.commit()

    via_route = await client.post(
        "/v1/transition-approvals",
        headers=_auth(scene.viewer),
        json={
            "security_finding_id": str(finding.id),
            "target_status": "false_positive",
            "justification": REASON,
        },
    )
    via_patch = await patch_status(
        client, scene.viewer, scene, finding.id, status="false_positive", justification=REASON
    )

    assert via_route.status_code == 403, via_route.text
    assert via_patch.status_code == 403, via_patch.text
    assert (await _finding(client, finding.id)).status == "analyzing"


async def _team(session: Any, group_id: uuid.UUID) -> Any:
    from models import Team

    return await session.get(Team, group_id)


async def test_a_request_is_asked_again_with_the_group_after_a_move(
    client: AsyncClient,
) -> None:
    """The developer is only a viewer in the group the project moved to while
    the request waited for the lock."""
    scene = await _scene(client, policy=["false_positive"])
    finding = (await _sast(client, scene))[0]
    await _set(client, finding.id, status="analyzing")
    async with _factory(client)() as s:
        await make_membership(
            s, user=scene.developer, team=await _team(s, scene.other_group_id), role="viewer"
        )
        await s.commit()

    response = await _while_locked(
        client,
        scene,
        lambda: _move_to(client, scene, scene.other_group_id),
        lambda: client.post(
            "/v1/transition-approvals",
            headers=_auth(scene.developer),
            json={
                "security_finding_id": str(finding.id),
                "target_status": "false_positive",
                "justification": REASON,
            },
        ),
    )

    assert response.status_code == 403, response.text
