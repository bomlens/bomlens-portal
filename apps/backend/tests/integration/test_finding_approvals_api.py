"""
Two-person approvals on security findings, holds and exceptions, over HTTP.

The SCA kind has its own file (``test_transition_approvals_api.py``); this one
drives the three subjects stage 2a adds through the same routes and the real
services on PostgreSQL. What it pins:

* permission before state for every kind (hardening rule 1): an outsider gets
  404 and the wrong person 403 whether the request is pending or decided;
* the group comes from the subject, not from the client or the row's copy;
* who may not decide: the requester, an exception's requester, and for a hold
  the designator and the maker of the baseline key (contract 4.5);
* the judgment lock and ``FOR UPDATE`` each hold on their own (rule 8);
* one audit row per change, with the derived group;
* the lifecycle of a request: reject and ask again; approve and the subject
  refuses another.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

from core.security import CurrentUser, create_access_token
from models import User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    principal_loaded_from_db,
)

pytestmark = pytest.mark.integration

ROUTE = "/v1/transition-approvals"
KINDS = ("security_finding", "hold", "exception")
COLUMN = {"security_finding": "security_finding_id", "hold": "hold_id", "exception": "exception_id"}
TARGET = {"security_finding": "false_positive", "hold": "fixed", "exception": "approved"}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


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


@dataclass
class Scene:
    org_id: uuid.UUID
    group_id: uuid.UUID
    other_group_id: uuid.UUID
    project_id: uuid.UUID
    requester: User
    approver: User
    developer: User
    outsider: User
    designator: User
    minter: User
    exc_requester: User
    superuser: User
    finding_id: uuid.UUID
    hold_id: uuid.UUID
    exception_id: uuid.UUID
    run_id: uuid.UUID

    def subject(self, kind: str) -> uuid.UUID:
        return {
            "security_finding": self.finding_id,
            "hold": self.hold_id,
            "exception": self.exception_id,
        }[kind]


async def _seed(client: AsyncClient, *, policy: list[str] | None = None) -> Scene:
    from models import (
        FindingException,
        GatePolicy,
        ProjectSecurityCheckBaselineKey,
        SecurityCheckRun,
        SecurityCheckUnit,
        SecurityFinding,
        SecurityFindingHold,
    )
    from services.api_key_service import issue_api_key

    async with _factory(client)() as s:
        org = await make_organization(s)
        group = await make_team(s, organization=org)
        other = await make_team(s, organization=org)
        users: dict[str, User] = {}
        for name, team, role in (
            ("requester", group, "group_admin"),
            ("approver", group, "group_admin"),
            ("developer", group, "developer"),
            ("outsider", other, "group_admin"),
            ("designator", group, "group_admin"),
            ("minter", group, "group_admin"),
            ("exc_requester", group, "group_admin"),
        ):
            users[name] = await make_user(s)
            await make_membership(s, user=users[name], team=team, role=role)
        superuser = await make_user(s, is_superuser=True)
        project = await make_project(s, team=group)
        s.add(
            GatePolicy(
                organization_id=org.id,
                team_id=None,
                approval_required_statuses=policy
                if policy is not None
                else ["false_positive", "fixed"],
            )
        )
        key, _plain = await issue_api_key(
            s,
            CurrentUser(
                id=superuser.id, email=superuser.email, role="super_admin", is_superuser=True
            ),
            name="ci",
            scope="project",
            team_id=None,
            project_id=project.id,
        )
        designation = ProjectSecurityCheckBaselineKey(
            project_id=project.id,
            check_type="sast",
            api_key_id=key.id,
            declared_default_branch=True,
            declared_full_scope=True,
            declared_unfiltered=True,
            key_kind="group_admin_issued",
            designated_by_user_id=users["designator"].id,
            key_minted_by_user_id=users["minter"].id,
        )
        s.add(designation)
        await s.flush()
        run = SecurityCheckRun(
            project_id=project.id,
            check_type="sast",
            source="sarif_upload",
            document_sha256="c" * 64,
            document_bytes=10,
            baseline_designation_id=designation.id,
        )
        unit = SecurityCheckUnit(
            project_id=project.id,
            check_type="sast",
            tool_family="semgrep",
            scan_target=uuid.uuid4().hex,
        )
        s.add_all([run, unit])
        await s.flush()
        hold = SecurityFindingHold(
            project_id=project.id,
            check_type="sast",
            unit_id=unit.id,
            run_id=run.id,
            reason="drop",
            finding_count=1,
        )
        now = datetime.now(tz=UTC)
        finding = SecurityFinding(
            project_id=project.id,
            check_type="sast",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="semgrep",
            rule_id="rule.a",
            fingerprint_basis="line",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
            status="analyzing",
        )
        exception = FindingException(
            project_id=project.id,
            scope_kind="project_rule",
            check_type="sast",
            rule_id="rule.a",
            justification="Compensated by input validation",
            decision_kind="accept",
            requested_by_user_id=users["exc_requester"].id,
            expires_on=date.today() + timedelta(days=30),
        )
        s.add_all([hold, finding, exception])
        await s.commit()
        return Scene(
            org_id=org.id,
            group_id=group.id,
            other_group_id=other.id,
            project_id=project.id,
            superuser=superuser,
            finding_id=finding.id,
            hold_id=hold.id,
            exception_id=exception.id,
            run_id=run.id,
            **users,
        )


async def _request(client: AsyncClient, user: User, kind: str, subject: uuid.UUID, **over: Any):
    body = {
        COLUMN[kind]: str(subject),
        "target_status": TARGET[kind],
        "justification": "the reason a reviewer can judge",
    }
    body.update(over)
    return await client.post(ROUTE, headers=_auth(user), json=body)


async def _decide(
    client: AsyncClient, user: User, approval_id: Any, *, approve: bool, note: str | None = None
):
    return await client.post(
        f"{ROUTE}/{approval_id}/decision",
        headers=_auth(user),
        json={"approve": approve, "note": note},
    )


async def _insert_approval(
    client: AsyncClient,
    scene: Scene,
    kind: str,
    *,
    state: str = "pending",
    team_id: uuid.UUID | None = None,
    requester: User | None = None,
    subject: uuid.UUID | None = None,
) -> uuid.UUID:
    from models import TransitionApproval

    async with _factory(client)() as s:
        row = TransitionApproval(
            team_id=team_id or scene.group_id,
            target_status=TARGET[kind],
            justification="the reason a reviewer can judge",
            requested_by_user_id=(requester or scene.requester).id,
            state=state,
        )
        setattr(row, COLUMN[kind], subject or scene.subject(kind))
        if state != "pending":
            row.decided_by_user_id = scene.approver.id
            row.decided_at = datetime.now(tz=UTC)
        s.add(row)
        await s.commit()
        return row.id


async def _row(client: AsyncClient, model: Any, row_id: Any) -> Any:
    async with _factory(client)() as s:
        return await s.get(model, uuid.UUID(str(row_id)))


async def _audit(client: AsyncClient, table: str, target_id: Any) -> list[Any]:
    from models import AuditLog

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(AuditLog)
            .where(AuditLog.target_table == table, AuditLog.target_id == str(target_id))
            .order_by(AuditLog.created_at)
        )
        return list(rows.scalars())


async def _set(client: AsyncClient, model: Any, row_id: uuid.UUID, **values: Any) -> None:
    async with _factory(client)() as s:
        await s.execute(sa.update(model).where(model.id == row_id).values(**values))
        await s.commit()


# ---------------------------------------------------------------------------
# Switched off
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
async def test_switched_off_the_new_subjects_do_not_exist(
    client, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Explicitly off: the workflow is on by default since 2a-14c.
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    scene = await _seed(client)
    pending = await _insert_approval(client, scene, kind)

    opened = await _request(client, scene.requester, kind, scene.subject(kind))
    decided = await _decide(client, scene.approver, pending, approve=False, note="no")
    queue = await client.get(ROUTE, headers=_auth(scene.approver))

    assert opened.status_code == 404, opened.text
    assert decided.status_code == 404, decided.text
    assert str(pending) not in {item["id"] for item in queue.json()["items"]}


# ---------------------------------------------------------------------------
# Request: shape, audit, and the queue
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
async def test_a_request_names_its_kind_and_derived_group(client, states_on, kind: str) -> None:
    scene = await _seed(client)
    requester = scene.developer if kind == "exception" else scene.requester

    opened = await _request(client, requester, kind, scene.subject(kind))

    assert opened.status_code == 201, opened.text
    body = opened.json()
    assert body["subject_kind"] == kind
    assert body[COLUMN[kind]] == str(scene.subject(kind))
    assert body["finding_id"] is None
    assert body["team_id"] == str(scene.group_id)
    assert body["project_id"] == str(scene.project_id)
    assert body["state"] == "pending"
    audit = await _audit(client, "transition_approvals", body["id"])
    assert [(a.action, a.group_id) for a in audit] == [("create", scene.group_id)]

    queue = await client.get(ROUTE, headers=_auth(scene.approver))
    item = next(i for i in queue.json()["items"] if i["id"] == body["id"])
    assert item["subject_kind"] == kind


async def test_the_queue_merges_every_kind_and_keeps_out_strangers(client, states_on) -> None:
    scene = await _seed(client)
    ids = {kind: await _insert_approval(client, scene, kind) for kind in KINDS}

    mine = await client.get(ROUTE, headers=_auth(scene.developer))
    theirs = await client.get(ROUTE, headers=_auth(scene.outsider))
    admin = await client.get(ROUTE, headers=_auth(scene.superuser))

    kinds = {i["id"]: i["subject_kind"] for i in mine.json()["items"]}
    assert {kinds[str(v)] for v in ids.values()} == set(KINDS)
    assert not {str(v) for v in ids.values()} & {i["id"] for i in theirs.json()["items"]}
    assert {str(v) for v in ids.values()} <= {i["id"] for i in admin.json()["items"]}


async def test_two_subjects_or_none_is_refused(client, states_on) -> None:
    scene = await _seed(client)
    both = await client.post(
        ROUTE,
        headers=_auth(scene.requester),
        json={
            "security_finding_id": str(scene.finding_id),
            "hold_id": str(scene.hold_id),
            "target_status": "fixed",
            "justification": "the reason a reviewer can judge",
        },
    )
    none = await client.post(
        ROUTE,
        headers=_auth(scene.requester),
        json={"target_status": "fixed", "justification": "the reason a reviewer can judge"},
    )
    assert both.status_code == 422, both.text
    assert none.status_code == 422, none.text


@pytest.mark.parametrize(
    ("kind", "target"),
    [("hold", "suppressed"), ("exception", "fixed"), ("security_finding", "approved")],
)
async def test_a_target_outside_the_kind_is_refused(client, states_on, kind, target) -> None:
    scene = await _seed(client)
    opened = await _request(
        client, scene.requester, kind, scene.subject(kind), target_status=target
    )
    assert opened.status_code == 422, opened.text


# ---------------------------------------------------------------------------
# Decide: permission before state, for every kind and every state
# ---------------------------------------------------------------------------


_DENIED = {
    "outsider": (404, "not_found"),
    "developer": (403, "not_team_admin"),
    "requester": (403, "self_decision"),
}


@pytest.mark.parametrize("state", ["pending", "approved", "rejected"])
@pytest.mark.parametrize("who", list(_DENIED))
@pytest.mark.parametrize("kind", KINDS)
async def test_the_wrong_person_hears_so_before_the_state(
    client, states_on, kind: str, who: str, state: str
) -> None:
    scene = await _seed(client)
    approval = await _insert_approval(client, scene, kind, state=state)

    decided = await _decide(client, getattr(scene, who), approval, approve=True, note="ok")

    code, reason = _DENIED[who]
    assert decided.status_code == code, decided.text
    assert decided.json()["reason"] == reason
    assert (await _row(client, _ta(), approval)).state == state


@pytest.mark.parametrize("state", ["approved", "rejected"])
@pytest.mark.parametrize("kind", KINDS)
async def test_a_decided_request_is_409_for_the_right_person(
    client, states_on, kind: str, state: str
) -> None:
    scene = await _seed(client)
    approval = await _insert_approval(client, scene, kind, state=state)

    decided = await _decide(client, scene.approver, approval, approve=False, note="no")

    assert decided.status_code == 409, decided.text
    assert decided.json()["reason"] == "already_decided"


@pytest.mark.parametrize("holder", ["designator", "minter"])
@pytest.mark.parametrize("state", ["pending", "approved"])
async def test_the_baseline_key_holders_may_not_release_the_hold(
    client, states_on, holder: str, state: str
) -> None:
    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "hold", state=state)

    decided = await _decide(client, getattr(scene, holder), approval, approve=True, note="ok")

    assert decided.status_code == 403, decided.text
    assert decided.json()["reason"] == "baseline_key_holder"


async def test_a_key_of_unknown_maker_excludes_the_designator_only(client, states_on) -> None:
    from models import ProjectSecurityCheckBaselineKey, SecurityCheckRun

    scene = await _seed(client)
    run = await _row(client, SecurityCheckRun, scene.run_id)
    await _set(
        client,
        ProjectSecurityCheckBaselineKey,
        run.baseline_designation_id,
        key_minted_by_user_id=None,
    )
    approval = await _insert_approval(client, scene, "hold")

    by_designator = await _decide(client, scene.designator, approval, approve=False, note="no")
    by_minter = await _decide(client, scene.minter, approval, approve=False, note="no")

    assert by_designator.status_code == 403, by_designator.text
    assert by_minter.status_code == 200, by_minter.text


@pytest.mark.parametrize("state", ["pending", "approved"])
async def test_the_exception_requester_may_not_decide_it(client, states_on, state: str) -> None:
    scene = await _seed(client)
    # Somebody else opened the approval request; the exception is still theirs.
    approval = await _insert_approval(client, scene, "exception", state=state)

    decided = await _decide(client, scene.exc_requester, approval, approve=True, note="ok")

    assert decided.status_code == 403, decided.text
    assert decided.json()["reason"] == "self_decision"


async def test_a_request_whose_asker_is_gone_cannot_be_decided(client, states_on) -> None:
    from models import TransitionApproval

    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "hold")
    await _set(client, TransitionApproval, approval, requested_by_user_id=None)

    decided = await _decide(client, scene.approver, approval, approve=False, note="no")

    assert decided.status_code == 403, decided.text
    assert decided.json()["reason"] == "not_team_admin"


def _utc_yesterday() -> date:
    # The service compares with the UTC date; a local date can be a day off.
    return datetime.now(tz=UTC).date() - timedelta(days=1)


def _asked_before(expires_on: date) -> dict[str, Any]:
    """An expiry moved back, with the request day moved before it: the table
    refuses an expiry on or before the request day (0108)."""
    asked = datetime.combine(expires_on - timedelta(days=1), datetime.min.time(), tzinfo=UTC)
    return {"expires_on": expires_on, "requested_at": asked}


def _ta() -> Any:
    from models import TransitionApproval

    return TransitionApproval


# ---------------------------------------------------------------------------
# The group comes from the subject
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
async def test_a_stale_group_copy_neither_grants_nor_hides(client, states_on, kind: str) -> None:
    """A row whose ``team_id`` names another group is decided by the subject's group."""
    scene = await _seed(client)
    approval = await _insert_approval(client, scene, kind, team_id=scene.other_group_id)

    stranger = await _decide(client, scene.outsider, approval, approve=False, note="no")
    stranger_queue = await client.get(ROUTE, headers=_auth(scene.outsider))
    owner_queue = await client.get(ROUTE, headers=_auth(scene.approver))

    assert stranger.status_code == 404, stranger.text
    assert str(approval) not in {i["id"] for i in stranger_queue.json()["items"]}
    item = next(i for i in owner_queue.json()["items"] if i["id"] == str(approval))
    assert item["team_id"] == str(scene.group_id)

    owner = await _decide(client, scene.approver, approval, approve=False, note="no")
    assert owner.status_code == 200, owner.text


@pytest.mark.parametrize("kind", KINDS)
async def test_a_moved_project_moves_its_requests(client, states_on, kind: str) -> None:
    from models import Project

    scene = await _seed(client)
    approval = await _insert_approval(client, scene, kind)
    await _set(client, Project, scene.project_id, group_id=scene.other_group_id)

    old_group = await _decide(client, scene.approver, approval, approve=False, note="no")
    assert old_group.status_code == 404, old_group.text
    new_group = await _decide(client, scene.outsider, approval, approve=False, note="no")
    assert new_group.status_code == 200, new_group.text
    assert new_group.json()["team_id"] == str(scene.other_group_id)


async def test_a_group_rule_exception_is_scoped_by_its_group(client, states_on) -> None:
    from models import FindingException

    scene = await _seed(client)
    async with _factory(client)() as s:
        rule = FindingException(
            group_id=scene.group_id,
            scope_kind="group_rule",
            check_type="sast",
            rule_id="rule.b",
            justification="Compensated across the group",
            decision_kind="accept",
            requested_by_user_id=scene.exc_requester.id,
            expires_on=date.today() + timedelta(days=30),
        )
        s.add(rule)
        await s.commit()

    opened = await _request(client, scene.developer, "exception", rule.id)
    assert opened.status_code == 201, opened.text
    assert opened.json()["project_id"] is None
    assert opened.json()["team_id"] == str(scene.group_id)
    outsider = await _decide(client, scene.outsider, opened.json()["id"], approve=True)
    assert outsider.status_code == 404, outsider.text
    decided = await _decide(client, scene.approver, opened.json()["id"], approve=True)
    assert decided.status_code == 200, decided.text
    assert (await _row(client, FindingException, rule.id)).status == "approved"


# ---------------------------------------------------------------------------
# Request: permission before state
# ---------------------------------------------------------------------------


async def _close_subject(client: AsyncClient, scene: Scene, kind: str) -> None:
    from models import FindingException, SecurityFinding, SecurityFindingHold

    now = datetime.now(tz=UTC)
    if kind == "hold":
        await _set(client, SecurityFindingHold, scene.hold_id, status="dismissed", decided_at=now)
    elif kind == "exception":
        await _set(
            client,
            FindingException,
            scene.exception_id,
            status="rejected",
            reject_reason="no",
            closed_at=now,
        )
    else:
        await _set(client, SecurityFinding, scene.finding_id, status=None)


@pytest.mark.parametrize("kind", KINDS)
async def test_a_closed_subject_is_409_for_members_and_404_for_strangers(
    client, states_on, kind: str
) -> None:
    scene = await _seed(client)
    await _close_subject(client, scene, kind)

    stranger = await _request(client, scene.outsider, kind, scene.subject(kind))
    member = await _request(client, scene.requester, kind, scene.subject(kind))

    assert stranger.status_code == 404, stranger.text
    assert member.status_code == 409, member.text
    assert member.json()["reason"] == "subject_state"


async def test_a_developer_asking_to_release_a_closed_hold_hears_the_grade(
    client, states_on
) -> None:
    scene = await _seed(client)
    await _close_subject(client, scene, "hold")

    opened = await _request(client, scene.developer, "hold", scene.hold_id)

    assert opened.status_code == 403, opened.text
    assert opened.json()["reason"] == "not_team_admin"


@pytest.mark.parametrize("kind", ["security_finding", "hold"])
async def test_a_status_the_policy_does_not_name_needs_no_request(
    client, states_on, kind: str
) -> None:
    scene = await _seed(client, policy=["suppressed"])
    opened = await _request(client, scene.requester, kind, scene.subject(kind))
    assert opened.status_code == 409, opened.text
    assert opened.json()["reason"] == "approval_not_required"


async def test_an_expired_exception_cannot_be_asked_for(client, states_on) -> None:
    from models import FindingException

    scene = await _seed(client)
    await _set(client, FindingException, scene.exception_id, **_asked_before(_utc_yesterday()))
    opened = await _request(client, scene.developer, "exception", scene.exception_id)
    assert opened.status_code == 409, opened.text
    assert opened.json()["reason"] == "subject_state"


@pytest.mark.parametrize("kind", KINDS)
async def test_one_open_request_per_subject(client, states_on, kind: str) -> None:
    scene = await _seed(client)
    first = await _request(client, scene.requester, kind, scene.subject(kind))
    second = await _request(client, scene.approver, kind, scene.subject(kind))
    assert first.status_code == 201, first.text
    assert second.status_code == 409, second.text
    assert second.json()["reason"] == "already_open"


# ---------------------------------------------------------------------------
# Lifecycle and what a decision applies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["security_finding", "hold"])
async def test_reject_then_ask_again(client, states_on, kind: str) -> None:
    scene = await _seed(client)
    first = await _request(client, scene.requester, kind, scene.subject(kind))
    rejected = await _decide(client, scene.approver, first.json()["id"], approve=False, note="no")
    again = await _request(client, scene.requester, kind, scene.subject(kind))

    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["state"] == "rejected"
    assert again.status_code == 201, again.text
    audit = await _audit(client, "transition_approvals", first.json()["id"])
    assert [(a.action, a.group_id) for a in audit] == [
        ("create", scene.group_id),
        ("update", scene.group_id),
    ]


async def test_approving_a_hold_release_applies_it(client, states_on) -> None:
    """Unit 2a-10 applies a hold release (``test_security_finding_holds_api.py``
    has the release of real held findings). This hold holds nothing, so the
    release closes it as dismissed, by the approver, and the request is spent."""
    from models import SecurityFindingHold

    scene = await _seed(client)
    opened = await _request(client, scene.requester, "hold", scene.hold_id)

    approved = await _decide(client, scene.approver, opened.json()["id"], approve=True)

    assert approved.status_code == 200, approved.text
    row = await _row(client, _ta(), opened.json()["id"])
    assert (row.state, row.decided_by_user_id) == ("approved", scene.approver.id)
    assert row.applied_at is not None
    hold = await _row(client, SecurityFindingHold, scene.hold_id)
    assert (hold.status, hold.decided_by_user_id) == ("dismissed", scene.approver.id)
    assert (await _row(client, _ta(), opened.json()["id"])).state == "approved"


async def test_an_approved_exception_is_approved_and_refuses_another_request(
    client, states_on
) -> None:
    from models import FindingException

    scene = await _seed(client)
    opened = await _request(client, scene.developer, "exception", scene.exception_id)

    approved = await _decide(client, scene.approver, opened.json()["id"], approve=True, note="ok")

    assert approved.status_code == 200, approved.text
    row = await _row(client, _ta(), opened.json()["id"])
    assert row.state == "approved" and row.applied_at is not None
    exception = await _row(client, FindingException, scene.exception_id)
    assert (exception.status, exception.approver_user_id) == ("approved", scene.approver.id)
    assert exception.approved_at is not None
    # One audit row per change: the decision and the exception it approved.
    assert [a.action for a in await _audit(client, "transition_approvals", row.id)] == [
        "create",
        "update",
    ]
    exception_audit = await _audit(client, "finding_exceptions", scene.exception_id)
    assert [(a.action, a.group_id) for a in exception_audit][-1] == ("update", scene.group_id)
    assert len([a for a in exception_audit if a.action == "update"]) == 1

    again = await _request(client, scene.developer, "exception", scene.exception_id)
    assert again.status_code == 409, again.text
    assert again.json()["reason"] == "subject_state"


async def test_rejecting_an_exception_needs_a_reason_and_closes_it(client, states_on) -> None:
    from models import FindingException

    scene = await _seed(client)
    opened = await _request(client, scene.developer, "exception", scene.exception_id)
    approval_id = opened.json()["id"]

    blank = await _decide(client, scene.approver, approval_id, approve=False, note="  ")
    assert blank.status_code == 422, blank.text
    assert blank.json()["reason"] == "note_required"
    assert (await _row(client, _ta(), approval_id)).state == "pending"
    assert (await _row(client, FindingException, scene.exception_id)).status == "requested"

    rejected = await _decide(client, scene.approver, approval_id, approve=False, note="too wide")
    assert rejected.status_code == 200, rejected.text
    exception = await _row(client, FindingException, scene.exception_id)
    assert (exception.status, exception.reject_reason) == ("rejected", "too wide")
    assert exception.closed_by_user_id == scene.approver.id
    again = await _request(client, scene.developer, "exception", scene.exception_id)
    assert again.status_code == 409, again.text


async def test_an_exception_that_expired_while_waiting_cannot_be_approved(
    client, states_on
) -> None:
    from models import FindingException

    scene = await _seed(client)
    opened = await _request(client, scene.developer, "exception", scene.exception_id)
    await _set(client, FindingException, scene.exception_id, **_asked_before(_utc_yesterday()))

    approved = await _decide(client, scene.approver, opened.json()["id"], approve=True)
    rejected = await _decide(client, scene.approver, opened.json()["id"], approve=False, note="x")

    assert approved.status_code == 409, approved.text
    assert approved.json()["reason"] == "subject_state"
    assert rejected.status_code == 200, rejected.text


async def test_an_exception_whose_requester_is_gone_cannot_be_approved(
    client, states_on
) -> None:
    from models import FindingException

    scene = await _seed(client)
    opened = await _request(client, scene.developer, "exception", scene.exception_id)
    await _set(client, FindingException, scene.exception_id, requested_by_user_id=None)

    approved = await _decide(client, scene.approver, opened.json()["id"], approve=True)

    assert approved.status_code == 403, approved.text
    assert (await _row(client, _ta(), opened.json()["id"])).state == "pending"


async def test_a_super_admin_may_decide_without_membership(client, states_on) -> None:
    scene = await _seed(client)
    opened = await _request(client, scene.developer, "exception", scene.exception_id)
    decided = await _decide(client, scene.superuser, opened.json()["id"], approve=True)
    assert decided.status_code == 200, decided.text


# ---------------------------------------------------------------------------
# Overlap between subjects
# ---------------------------------------------------------------------------


async def test_requests_on_overlapping_subjects_stand_together(client, states_on) -> None:
    """A finding's own request, an exception covering it and its hold, all open."""
    from services.finding_approval_service import security_findings_with_open_approval

    scene = await _seed(client)
    for kind in KINDS:
        requester = scene.developer if kind == "exception" else scene.requester
        opened = await _request(client, requester, kind, scene.subject(kind))
        assert opened.status_code == 201, (kind, opened.text)

    async with _factory(client)() as s:
        other = uuid.uuid4()
        assert await security_findings_with_open_approval(s, [scene.finding_id, other]) == {
            scene.finding_id
        }
        assert await security_findings_with_open_approval(s, []) == set()


async def test_a_decided_finding_request_is_not_open(client, states_on) -> None:
    from services.finding_approval_service import security_findings_with_open_approval

    scene = await _seed(client)
    await _insert_approval(client, scene, "security_finding", state="rejected")
    async with _factory(client)() as s:
        assert await security_findings_with_open_approval(s, [scene.finding_id]) == set()


# ---------------------------------------------------------------------------
# The judgment lock and FOR UPDATE, each on its own
# ---------------------------------------------------------------------------


async def _hold_lock_then(
    client: AsyncClient, scene: Scene, change: Any, *, lock: bool, row_lock: bool
) -> Any:
    """Hold the lock (and/or the hold's row) while a request runs, change it, commit."""
    from models import SecurityFindingHold
    from services.security_check_ingest_service import acquire_judgment_lock_async

    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            if lock:
                await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            if row_lock:
                await s.execute(
                    sa.select(SecurityFindingHold.id)
                    .where(SecurityFindingHold.id == scene.hold_id)
                    .with_for_update()
                )
            ready.set()
            await asyncio.sleep(0.6)
            await change(s)
            await s.commit()

    async def requester() -> Any:
        await ready.wait()
        return await _request(client, scene.requester, "hold", scene.hold_id)

    _, response = await asyncio.gather(holder(), requester())
    return response


async def _dismiss(s: Any, scene: Scene) -> None:
    from models import SecurityFindingHold

    await s.execute(
        sa.update(SecurityFindingHold)
        .where(SecurityFindingHold.id == scene.hold_id)
        .values(status="dismissed", decided_at=datetime.now(tz=UTC))
    )


async def test_a_request_waits_for_the_judgment_lock(client, states_on) -> None:
    """Only the advisory lock is held, no row: the request must still wait."""
    scene = await _seed(client)
    response = await _hold_lock_then(
        client, scene, lambda s: _dismiss(s, scene), lock=True, row_lock=False
    )
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "subject_state"


async def test_a_request_reads_the_subject_for_update(client, states_on) -> None:
    """Only the row is locked, no advisory lock: the request must wait on the row."""
    scene = await _seed(client)
    response = await _hold_lock_then(
        client, scene, lambda s: _dismiss(s, scene), lock=False, row_lock=True
    )
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "subject_state"


async def test_a_decision_waits_for_the_judgment_lock(client, states_on) -> None:
    from services.security_check_ingest_service import acquire_judgment_lock_async

    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "hold")
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await _dismiss(s, scene)
            await s.commit()

    async def decider() -> Any:
        await ready.wait()
        return await _decide(client, scene.approver, approval, approve=True)

    _, response = await asyncio.gather(holder(), decider())
    # Approving reads the hold under the lock: dismissed, so not approvable.
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "subject_state"


async def test_a_lock_held_too_long_answers_busy(
    client, states_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import finding_approval_service

    monkeypatch.setattr(
        finding_approval_service, "security_finding_api_lock_timeout_seconds", lambda: 1
    )
    scene = await _seed(client)
    response = await _hold_lock_then(
        client, scene, lambda s: asyncio.sleep(1.5), lock=True, row_lock=False
    )
    assert response.status_code == 503, response.text
    assert response.json()["reason"] == "subject_busy"
    assert response.headers["Retry-After"] == "5"
    async with _factory(client)() as s:
        count = await s.scalar(
            sa.select(sa.func.count())
            .select_from(_ta())
            .where(_ta().hold_id == scene.hold_id)
        )
    assert count == 0


# ---------------------------------------------------------------------------
# Service layer, without the route
# ---------------------------------------------------------------------------


async def test_the_service_hides_before_the_grade(client, states_on) -> None:
    """The route adds nothing: the service itself answers 404 to a stranger."""
    from services.finding_approval_service import request_approval
    from services.transition_approval_service import ApprovalNotFound

    scene = await _seed(client)
    async with _factory(client)() as s:
        stranger = await principal_loaded_from_db(s, user=scene.outsider)
        with pytest.raises(ApprovalNotFound):
            await request_approval(
                s,
                stranger,
                kind="hold",
                subject_id=scene.hold_id,
                target_status="fixed",
                justification="the reason a reviewer can judge",
            )


async def test_asking_to_suppress_a_security_finding_needs_the_grade(client, states_on) -> None:
    """The same bar as the direct transition: ``suppressed`` is a Group Admin's,
    and since 2a-09 no gate allows it on the findings layer (an exception
    replaces it). The grade is answered first."""
    scene = await _seed(client, policy=["suppressed"])

    developer = await _request(
        client, scene.developer, "security_finding", scene.finding_id, target_status="suppressed"
    )
    admin = await _request(
        client, scene.requester, "security_finding", scene.finding_id, target_status="suppressed"
    )

    assert developer.status_code == 403, developer.text
    assert admin.status_code == 422, admin.text
    assert "suppressed" not in admin.json()["allowed_to"]
    assert "exception instead" in admin.json()["detail"]


async def test_a_decision_made_while_waiting_for_the_lock_is_seen(client, states_on) -> None:
    """The row is read again under the lock, not taken from the first read."""
    from models import TransitionApproval
    from services.security_check_ingest_service import acquire_judgment_lock_async

    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "hold")
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(TransitionApproval)
                .where(TransitionApproval.id == approval)
                .values(
                    state="rejected",
                    decided_by_user_id=scene.designator.id,
                    decided_at=datetime.now(tz=UTC),
                )
            )
            await s.commit()

    async def decider() -> Any:
        await ready.wait()
        return await _decide(client, scene.approver, approval, approve=False, note="no")

    _, response = await asyncio.gather(holder(), decider())
    assert response.status_code == 409, response.text
    assert response.json()["reason"] == "already_decided"
    assert (await _row(client, TransitionApproval, approval)).decided_by_user_id == (
        scene.designator.id
    )


async def test_the_grade_is_answered_before_the_findings_state(client, states_on) -> None:
    """A developer asking to suppress a finding outside the workflow hears 403, not 409.

    The transition matrix checks the grade too, but only after the state; this
    pins the earlier check on its own (hardening rule 8).
    """
    from models import SecurityFinding

    scene = await _seed(client, policy=["suppressed"])
    await _set(client, SecurityFinding, scene.finding_id, status=None)

    developer = await _request(
        client, scene.developer, "security_finding", scene.finding_id, target_status="suppressed"
    )

    assert developer.status_code == 403, developer.text


async def test_a_request_is_held_to_the_transition_matrix(client, states_on) -> None:
    from models import SecurityFinding

    scene = await _seed(client)
    await _set(client, SecurityFinding, scene.finding_id, status="new")

    opened = await _request(client, scene.requester, "security_finding", scene.finding_id)

    # new -> false_positive is not a legal move; analyzing comes first.
    assert opened.status_code == 422, opened.text


# ---------------------------------------------------------------------------
# Security review follow-ups
# ---------------------------------------------------------------------------


async def test_rejecting_needs_the_exception_still_requested(client, states_on) -> None:
    from models import FindingException

    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "exception")
    await _set(
        client,
        FindingException,
        scene.exception_id,
        status="approved",
        approver_user_id=scene.approver.id,
        approved_at=datetime.now(tz=UTC),
    )

    rejected = await _decide(client, scene.approver, approval, approve=False, note="too wide")

    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["reason"] == "subject_state"
    row = await _row(client, _ta(), approval)
    assert (row.state, row.decided_by_user_id) == ("pending", None)
    assert (await _row(client, FindingException, scene.exception_id)).status == "approved"


@pytest.mark.parametrize("gone", ["designator", "designation"])
async def test_an_unknown_designator_leaves_the_hold_to_a_super_admin(
    client, states_on, gone: str
) -> None:
    from models import ProjectSecurityCheckBaselineKey, SecurityCheckRun

    scene = await _seed(client)
    run = await _row(client, SecurityCheckRun, scene.run_id)
    if gone == "designator":
        await _set(
            client,
            ProjectSecurityCheckBaselineKey,
            run.baseline_designation_id,
            designated_by_user_id=None,
        )
    else:
        await _set(client, SecurityCheckRun, scene.run_id, baseline_designation_id=None)
    approval = await _insert_approval(client, scene, "hold")

    decided = await _decide(client, scene.approver, approval, approve=False, note="no")
    by_root = await _decide(client, scene.superuser, approval, approve=False, note="no")

    assert decided.status_code == 403, decided.text
    assert decided.json()["reason"] == "baseline_key_holder"
    # Unit 2a-10: a super admin decides then.
    assert by_root.status_code == 200, by_root.text
    assert by_root.json()["state"] == "rejected"


async def _move_project_while_locked(client: AsyncClient, scene: Scene, call: Any) -> Any:
    from models import Project
    from services.security_check_ingest_service import acquire_judgment_lock_async

    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await acquire_judgment_lock_async(s, scene.project_id, "sast", timeout_seconds=30)
            ready.set()
            await asyncio.sleep(0.6)
            await s.execute(
                sa.update(Project)
                .where(Project.id == scene.project_id)
                .values(group_id=scene.other_group_id)
            )
            await s.commit()

    async def caller() -> Any:
        await ready.wait()
        return await call()

    _, response = await asyncio.gather(holder(), caller())
    return response


async def test_a_move_while_waiting_for_the_lock_is_seen_by_a_request(
    client, states_on
) -> None:
    scene = await _seed(client)
    response = await _move_project_while_locked(
        client, scene, lambda: _request(client, scene.requester, "hold", scene.hold_id)
    )
    assert response.status_code == 404, response.text
    assert await _count_hold_approvals(client, scene) == 0


async def test_a_move_while_waiting_for_the_lock_is_seen_by_a_decision(
    client, states_on
) -> None:
    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "hold")
    response = await _move_project_while_locked(
        client,
        scene,
        lambda: _decide(client, scene.approver, approval, approve=False, note="no"),
    )
    assert response.status_code == 404, response.text
    assert (await _row(client, _ta(), approval)).state == "pending"


async def _count_hold_approvals(client: AsyncClient, scene: Scene) -> int:
    async with _factory(client)() as s:
        count = await s.scalar(
            sa.select(sa.func.count()).select_from(_ta()).where(_ta().hold_id == scene.hold_id)
        )
    return int(count or 0)


async def test_a_locked_group_rule_answers_busy_in_time(
    client, states_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No judgment lock for a group rule, but its row lock is bounded too."""
    from models import FindingException
    from services import finding_approval_service

    monkeypatch.setattr(
        finding_approval_service, "security_finding_api_lock_timeout_seconds", lambda: 1
    )
    scene = await _seed(client)
    async with _factory(client)() as s:
        rule = FindingException(
            group_id=scene.group_id,
            scope_kind="group_rule",
            check_type="sast",
            rule_id="rule.c",
            justification="Compensated across the group",
            decision_kind="accept",
            requested_by_user_id=scene.exc_requester.id,
            expires_on=date.today() + timedelta(days=30),
        )
        s.add(rule)
        await s.commit()
    ready = asyncio.Event()

    async def holder() -> None:
        async with _factory(client)() as s:
            await s.execute(
                sa.select(FindingException.id)
                .where(FindingException.id == rule.id)
                .with_for_update()
            )
            ready.set()
            await asyncio.sleep(2.5)
            await s.commit()

    async def requester() -> Any:
        await ready.wait()
        return await _request(client, scene.developer, "exception", rule.id)

    _, response = await asyncio.gather(holder(), requester())
    assert response.status_code == 503, response.text
    assert response.json()["reason"] == "subject_busy"


async def test_the_expiry_is_compared_with_the_utc_date(
    client, states_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An exception expiring on day D is still open at 23:30 UTC on D."""
    from models import FindingException
    from services import finding_approval_service

    day = date(2026, 1, 1)

    class _Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return datetime(2026, 1, 1, 23, 30, tzinfo=UTC).astimezone(tz)

    monkeypatch.setattr(finding_approval_service, "datetime", _Clock)
    scene = await _seed(client)
    await _set(client, FindingException, scene.exception_id, **_asked_before(day))

    opened = await _request(client, scene.developer, "exception", scene.exception_id)

    assert opened.status_code == 201, opened.text


@pytest.mark.parametrize(("length", "code"), [(4000, 201), (4001, 422)])
async def test_a_justification_has_a_ceiling(client, states_on, length: int, code: int) -> None:
    scene = await _seed(client)
    opened = await _request(
        client, scene.requester, "hold", scene.hold_id, justification="x" * length
    )
    assert opened.status_code == code, opened.text


@pytest.mark.parametrize(("length", "code"), [(4000, 200), (4001, 422)])
async def test_a_note_has_a_ceiling(client, states_on, length: int, code: int) -> None:
    scene = await _seed(client)
    approval = await _insert_approval(client, scene, "hold")
    decided = await _decide(client, scene.approver, approval, approve=False, note="n" * length)
    assert decided.status_code == code, decided.text


async def test_a_move_cannot_land_between_the_check_and_the_write(
    client, states_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project is read FOR SHARE under the lock: a move waits for the request."""
    import time

    from models import Project
    from services import finding_approval_service

    scene = await _seed(client)
    checked = asyncio.Event()
    waited: list[float] = []
    original = finding_approval_service._HoldSubject.check_request

    async def slow_check(self: Any, *args: Any, **kwargs: Any) -> None:
        checked.set()
        await asyncio.sleep(0.6)
        await original(self, *args, **kwargs)

    monkeypatch.setattr(finding_approval_service._HoldSubject, "check_request", slow_check)

    async def mover() -> None:
        await checked.wait()
        async with _factory(client)() as s:
            started = time.monotonic()
            await s.execute(
                sa.update(Project)
                .where(Project.id == scene.project_id)
                .values(group_id=scene.other_group_id)
            )
            waited.append(time.monotonic() - started)
            await s.commit()

    _, response = await asyncio.gather(
        mover(), _request(client, scene.requester, "hold", scene.hold_id)
    )
    assert response.status_code == 201, response.text
    # The move waited for the request's transaction (most of the 0.6 s pause)
    # instead of committing while the request still acted on the old group.
    assert waited and waited[0] > 0.3, waited
