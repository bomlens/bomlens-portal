# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding exceptions over HTTP, the ingest and the expiry sweep (unit 2a-11).

Real routes, services and PostgreSQL; every assertion reads committed rows
through a session that did not write them (hardening rule 6). What it pins:

* the lifecycle (C15, C16): ask, approve, a new finding in scope, expire,
  revoke, with the finding's own status untouched throughout (N5);
* who may ask (a wider scope needs a Team Admin), decide (not the
  requester) and revoke (a Team Admin or the requester), and the order of
  the answers (rule 1);
* the expiry date: after today and within the cap, when asked and again when
  approved under a lowered cap;
* one open exception per scope;
* which exception a finding records when several cover it, and the fallback
  when one ends;
* the SQL reading of path patterns equals the Python one (rule 2);
* one audit row per changed finding and per exception change (R13);
* the judgment lock bounds a revocation and an approval (503, Retry-After).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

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
from tests.unit.test_finding_exception_rules import PATH_CASES

pytestmark = pytest.mark.integration

APPROVALS = "/v1/transition-approvals"
JUSTIFICATION = "Compensated by the input validation in front of it"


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


def _today() -> date:
    return datetime.now(tz=UTC).date()


@dataclass
class Scene:
    group_id: uuid.UUID
    child_id: uuid.UUID
    project_id: uuid.UUID
    child_project_id: uuid.UUID
    admin: User
    admin2: User
    developer: User
    developer2: User
    viewer: User
    outsider: User
    child_viewer: User
    findings: dict[str, uuid.UUID]


#: name -> (project, gate, rule, location, status)
FINDINGS: dict[str, tuple[str, str, str, str | None, str | None]] = {
    "src_r1": ("p", "sast", "r1", "src/a.py", "new"),
    "tests_r1": ("p", "sast", "r1", "tests/t.py", "analyzing"),
    "tests_r2_fixed": ("p", "sast", "r2", "tests/u.py", "fixed"),
    "infra_iac": ("p", "iac", "r1", "infra/main.tf", "new"),
    "pr_only": ("p", "sast", "r3", "tests/pr.py", None),
    "child_r1": ("c", "sast", "r1", "lib/x.py", "new"),
    "sca_pkg": ("p", "sca", "CVE-2026-0001", "deps/requirements.txt", "new"),
}


async def _seed(client: AsyncClient) -> Scene:
    from models import SecurityFinding

    async with _factory(client)() as s:
        org = await make_organization(s)
        group = await make_team(s, organization=org)
        child = await make_team(s, organization=org, parent=group)
        other = await make_team(s, organization=org)
        people: dict[str, User] = {}
        for name, team, role in (
            ("admin", group, "group_admin"),
            ("admin2", group, "group_admin"),
            ("developer", group, "developer"),
            ("developer2", group, "developer"),
            ("viewer", group, "viewer"),
            ("outsider", other, "group_admin"),
            ("child_viewer", child, "viewer"),
        ):
            people[name] = await make_user(s)
            await make_membership(s, user=people[name], team=team, role=role)
        project = await make_project(s, team=group)
        child_project = await make_project(s, team=child)
        now = datetime.now(tz=UTC)
        ids: dict[str, uuid.UUID] = {}
        for name, (where, gate, rule, location, status) in FINDINGS.items():
            row = SecurityFinding(
                project_id=project.id if where == "p" else child_project.id,
                check_type=gate,
                fingerprint=uuid.uuid4().hex * 2,
                fingerprint_version=1,
                tool_family="semgrep",
                rule_id=rule,
                location_uri=location,
                fingerprint_basis="line",
                severity="high",
                first_seen_at=now,
                last_seen_at=now,
                first_seen_baseline_at=now if status is not None else None,
                last_seen_baseline_at=now if status is not None else None,
                status=status,
                resolved_at=now if status == "fixed" else None,
            )
            s.add(row)
            await s.flush()
            ids[name] = row.id
        await s.commit()
        return Scene(
            group_id=group.id,
            child_id=child.id,
            project_id=project.id,
            child_project_id=child_project.id,
            findings=ids,
            **people,
        )


def _project_route(scene: Scene, suffix: str = "") -> str:
    return f"/v1/projects/{scene.project_id}/finding-exceptions{suffix}"


def _group_route(group_id: uuid.UUID, suffix: str = "") -> str:
    return f"/v1/groups/{group_id}/finding-exceptions{suffix}"


def _body(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "justification": JUSTIFICATION,
        "decision_kind": "accept",
        "expires_on": (_today() + timedelta(days=30)).isoformat(),
    }
    body.update(over)
    return body


async def _ask(client: AsyncClient, user: User, scene: Scene, **over: Any) -> Any:
    return await client.post(_project_route(scene), headers=_auth(user), json=_body(**over))


async def _ask_finding(client: AsyncClient, user: User, scene: Scene, name: str, **over: Any):
    return await _ask(
        client,
        user,
        scene,
        scope_kind="finding",
        security_finding_id=str(scene.findings[name]),
        **over,
    )


async def _decide(client: AsyncClient, user: User, approval_id: Any, *, approve: bool = True):
    return await client.post(
        f"{APPROVALS}/{approval_id}/decision",
        headers=_auth(user),
        json={"approve": approve, "note": None if approve else "too wide for now"},
    )


async def _approved(client: AsyncClient, asker: User, decider: User, scene: Scene, **over: Any):
    opened = await _ask(client, asker, scene, **over)
    assert opened.status_code == 201, opened.text
    decided = await _decide(client, decider, opened.json()["approval_id"])
    assert decided.status_code == 200, decided.text
    return opened.json()


async def _recorded(client: AsyncClient, scene: Scene) -> dict[str, uuid.UUID | None]:
    from models import SecurityFinding

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(SecurityFinding.id, SecurityFinding.active_exception_id).where(
                SecurityFinding.id.in_(list(scene.findings.values()))
            )
        )
        by_id = dict(rows.all())
    return {name: by_id[fid] for name, fid in scene.findings.items()}


async def _exception(client: AsyncClient, exception_id: Any) -> Any:
    from models import FindingException

    async with _factory(client)() as s:
        return await s.get(FindingException, uuid.UUID(str(exception_id)))


async def _finding_audits(client: AsyncClient, cause: str, exception_id: Any) -> list[Any]:
    from models import AuditLog

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(AuditLog).where(
                AuditLog.target_table == "security_findings",
                AuditLog.diff["cause"].astext == cause,
                AuditLog.diff["exception_id"].astext == str(exception_id),
            )
        )
        return list(rows.scalars())


async def _exception_audits(client: AsyncClient, exception_id: Any, status: str) -> list[Any]:
    from models import AuditLog

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(AuditLog).where(
                AuditLog.target_table == "finding_exceptions",
                AuditLog.target_id == str(exception_id),
                AuditLog.diff["status"].astext == status,
            )
        )
        return list(rows.scalars())


async def _set(client: AsyncClient, model: Any, row_id: Any, **values: Any) -> None:
    async with _factory(client)() as s:
        await s.execute(sa.update(model).where(model.id == uuid.UUID(str(row_id))).values(**values))
        await s.commit()


# ---------------------------------------------------------------------------
# Switched off
# ---------------------------------------------------------------------------


async def test_switched_off_every_route_answers_404(
    client, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Explicitly off: the workflow is on by default since 2a-14c.
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    scene = await _seed(client)
    some = uuid.uuid4()
    calls = [
        ("POST", _project_route(scene), _body(scope_kind="finding", security_finding_id=str(some))),
        ("GET", _project_route(scene), None),
        ("GET", _project_route(scene, f"/{some}"), None),
        ("POST", _project_route(scene, f"/{some}/revoke"), {"reason": "no longer needed"}),
        ("POST", _group_route(scene.group_id), _body(check_type="sast", rule_id="r1")),
        ("GET", _group_route(scene.group_id), None),
        ("GET", _group_route(scene.group_id, f"/{some}"), None),
        ("POST", _group_route(scene.group_id, f"/{some}/revoke"), {"reason": "no longer"}),
    ]
    for method, url, body in calls:
        response = await client.request(method, url, headers=_auth(scene.admin), json=body)
        assert response.status_code == 404, (url, response.text)
        assert response.json()["type"].endswith("security-findings-disabled"), url


# ---------------------------------------------------------------------------
# Lifecycle: ask, approve, a finding in scope, expire, revoke (C15, C16)
# ---------------------------------------------------------------------------


async def test_the_lifecycle_of_a_finding_exception(client, states_on, monkeypatch) -> None:
    from models import FindingException, SecurityFinding

    scene = await _seed(client)
    # Pausing the SLA is an explicit choice (security review N5).
    opened = await _ask_finding(client, scene.developer, scene, "src_r1", pauses_sla=True)
    assert opened.status_code == 201, opened.text
    body = opened.json()
    assert body["pauses_sla"] is True
    assert (body["status"], body["scope_kind"], body["check_type"]) == (
        "requested",
        "finding",
        "sast",
    )
    assert body["group_id"] == str(scene.group_id)
    assert body["covered_finding_count"] == 0
    # Asking changes no finding.
    assert (await _recorded(client, scene))["src_r1"] is None
    queue = await client.get(APPROVALS, headers=_auth(scene.admin))
    assert body["approval_id"] in {i["id"] for i in queue.json()["items"]}

    # The requester cannot decide; another Team Admin can.
    assert (await _decide(client, scene.developer, body["approval_id"])).status_code == 403
    decided = await _decide(client, scene.admin, body["approval_id"])
    assert decided.status_code == 200, decided.text
    recorded = await _recorded(client, scene)
    assert recorded["src_r1"] == uuid.UUID(body["id"])
    assert {k for k, v in recorded.items() if v is not None} == {"src_r1"}
    assert len(await _finding_audits(client, "exception_approved", body["id"])) == 1

    detail = await client.get(
        f"/v1/projects/{scene.project_id}/findings/{scene.findings['src_r1']}",
        headers=_auth(scene.viewer),
    )
    assert detail.status_code == 200, detail.text
    assert (detail.json()["status"], detail.json()["effective_status"]) == ("new", "suppressed")
    assert detail.json()["sla_paused"] is True
    assert detail.json()["exception_expires_on"] == body["expires_on"]
    listed = await client.get(
        f"/v1/projects/{scene.project_id}/findings",
        params={"excepted": "true"},
        headers=_auth(scene.viewer),
    )
    assert [i["id"] for i in listed.json()["items"]] == [str(scene.findings["src_r1"])]
    shown = await client.get(_project_route(scene, f"/{body['id']}"), headers=_auth(scene.viewer))
    assert (shown.json()["status"], shown.json()["covered_finding_count"]) == ("approved", 1)

    # Expiry: the day passes, the sweep ends it and tells the people.
    sent: list[dict[str, Any]] = []
    _capture_notifications(monkeypatch, sent)
    await _set(
        client,
        FindingException,
        body["id"],
        expires_on=_today() - timedelta(days=1),
        requested_at=datetime.now(tz=UTC) - timedelta(days=2),
    )
    from tasks.security_finding_exception_expiry import security_finding_exception_expiry_task

    summary = security_finding_exception_expiry_task.run()
    assert summary["expired"] >= 1 and summary["failed"] == 0
    row = await _exception(client, body["id"])
    assert (row.status, row.closed_by_user_id) == ("expired", None)
    assert row.closed_at is not None
    assert (await _recorded(client, scene))["src_r1"] is None
    async with _factory(client)() as s:
        status = (
            await s.execute(
                sa.select(SecurityFinding.status).where(
                    SecurityFinding.id == scene.findings["src_r1"]
                )
            )
        ).scalar_one()
    assert status == "new"
    assert len(await _finding_audits(client, "exception_expired", body["id"])) == 1
    assert [a.diff["status"] for a in await _exception_audits(client, body["id"], "expired")] == [
        "expired"
    ]
    mine = [n for n in sent if n["in_app_target_id"] == body["id"]]
    recipients = {n["user_id"] for n in mine}
    assert {str(scene.developer.id), str(scene.admin.id), str(scene.admin2.id)} <= recipients
    assert str(scene.viewer.id) not in recipients
    assert all(n["in_app_message_key"] == "security_finding_exception_expired" for n in mine)
    assert mine[0]["in_app_params"]["finding_count"] == 1

    # A second pass finds nothing more to do for it.
    again = security_finding_exception_expiry_task.run()
    assert again["failed"] == 0
    assert len(await _finding_audits(client, "exception_expired", body["id"])) == 1
    assert len(await _exception_audits(client, body["id"], "expired")) == 1

    # An expired exception is not revoked, and the finding takes a new one.
    revoked = await client.post(
        _project_route(scene, f"/{body['id']}/revoke"),
        headers=_auth(scene.admin),
        json={"reason": "no longer needed"},
    )
    assert revoked.status_code == 409, revoked.text
    assert revoked.json()["reason"] == "not_approved"
    second = await _ask_finding(client, scene.developer, scene, "src_r1")
    assert second.status_code == 201, second.text


def _capture_notifications(monkeypatch: pytest.MonkeyPatch, sink: list[dict[str, Any]]) -> None:
    import tasks.notify

    def delay(kind: str, context: Any, channels: Any, recipients: Any, **kwargs: Any) -> None:
        sink.append({"kind": kind, **kwargs})

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", delay)


async def test_revoking_takes_the_exception_off_and_the_next_one_on(client, states_on) -> None:
    """Two cover a finding: the narrower one wins; revoked, the wider one takes over."""
    scene = await _seed(client)
    rule = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="project_rule",
        check_type="sast",
        rule_id="r1",
    )
    own = await _approved(
        client,
        scene.developer,
        scene.admin,
        scene,
        scope_kind="finding",
        security_finding_id=str(scene.findings["src_r1"]),
    )
    recorded = await _recorded(client, scene)
    assert recorded["src_r1"] == uuid.UUID(own["id"])
    assert recorded["tests_r1"] == uuid.UUID(rule["id"])
    assert recorded["infra_iac"] is None  # same rule id, another gate
    assert recorded["child_r1"] is None  # another project

    # The requester (a developer) may revoke their own; another developer not.
    other = await client.post(
        _project_route(scene, f"/{own['id']}/revoke"),
        headers=_auth(scene.developer2),
        json={"reason": "not needed"},
    )
    assert other.status_code == 403, other.text
    revoked = await client.post(
        _project_route(scene, f"/{own['id']}/revoke"),
        headers=_auth(scene.developer),
        json={"reason": "  the fix shipped  "},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked"
    row = await _exception(client, own["id"])
    assert (row.revoke_reason, row.closed_by_user_id) == ("the fix shipped", scene.developer.id)
    assert (await _recorded(client, scene))["src_r1"] == uuid.UUID(rule["id"])
    audits = await _finding_audits(client, "exception_revoked", own["id"])
    assert [(a.target_id, a.diff["active_exception_id"], a.diff["previous"]) for a in audits] == [
        (str(scene.findings["src_r1"]), rule["id"], {"active_exception_id": own["id"]})
    ]
    assert audits[0].actor_user_id == scene.developer.id

    # A Team Admin revokes the rule; nothing covers the findings now.
    gone = await client.post(
        _project_route(scene, f"/{rule['id']}/revoke"),
        headers=_auth(scene.admin2),
        json={"reason": "rule fixed upstream"},
    )
    assert gone.status_code == 200, gone.text
    assert not any((await _recorded(client, scene)).values())
    assert len(await _finding_audits(client, "exception_revoked", rule["id"])) == 2


async def test_a_path_pattern_without_a_gate_covers_every_gate(client, states_on) -> None:
    scene = await _seed(client)
    every = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="path_pattern",
        path_pattern="  tests/**  ",
    )
    assert every["path_pattern"] == "tests/**"
    recorded = await _recorded(client, scene)
    covered = {k for k, v in recorded.items() if v is not None}
    # Status is not the question: fixed and outside-the-workflow findings
    # record it too and read as their own status.
    assert covered == {"tests_r1", "tests_r2_fixed", "pr_only"}

    narrowed = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="path_pattern",
        path_pattern="infra/*.tf",
        check_type="iac",
        rule_id="r1",
    )
    assert (await _recorded(client, scene))["infra_iac"] == uuid.UUID(narrowed["id"])


async def test_the_database_reads_a_path_pattern_as_python_does(client, states_on) -> None:
    from services.finding_exception_rules import path_matches, sql_regex

    async with _factory(client)() as s:
        for pattern, location, covered in PATH_CASES:
            got = (
                await s.execute(
                    sa.select(sa.literal(location).op("~")(sa.literal(sql_regex(pattern))))
                )
            ).scalar_one()
            assert got is covered is path_matches(pattern, location), (pattern, location)


async def test_a_group_rule_reaches_the_groups_below(client, states_on) -> None:
    scene = await _seed(client)
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    assert opened.status_code == 201, opened.text
    rule = opened.json()
    assert (rule["scope_kind"], rule["project_id"], rule["group_id"]) == (
        "group_rule",
        None,
        str(scene.group_id),
    )
    decided = await _decide(client, scene.admin2, rule["approval_id"])
    assert decided.status_code == 200, decided.text
    recorded = await _recorded(client, scene)
    assert {k for k, v in recorded.items() if v is not None} == {
        "src_r1",
        "tests_r1",
        "child_r1",
    }

    # Read from the child group and through a project of it: inherited.
    from_child = await client.get(_group_route(scene.child_id), headers=_auth(scene.admin))
    assert [(i["id"], i["inherited"]) for i in from_child.json()["items"]] == [(rule["id"], True)]
    from_project = await client.get(
        f"/v1/projects/{scene.child_project_id}/finding-exceptions/{rule['id']}",
        headers=_auth(scene.viewer),
    )
    assert from_project.status_code == 200, from_project.text
    assert (from_project.json()["inherited"], from_project.json()["covered_finding_count"]) == (
        True,
        1,
    )
    own = await client.get(
        _group_route(scene.group_id, f"/{rule['id']}"), headers=_auth(scene.viewer)
    )
    assert (own.json()["inherited"], own.json()["covered_finding_count"]) == (False, 3)

    # Not revocable through a project, and not seen by an outsider.
    via_project = await client.post(
        _project_route(scene, f"/{rule['id']}/revoke"),
        headers=_auth(scene.admin),
        json={"reason": "wrong route"},
    )
    assert via_project.status_code == 404, via_project.text
    hidden = await client.get(_group_route(scene.group_id), headers=_auth(scene.outsider))
    assert hidden.status_code == 404, hidden.text

    revoked = await client.post(
        _group_route(scene.group_id, f"/{rule['id']}/revoke"),
        headers=_auth(scene.admin2),
        json={"reason": "fixed across the group"},
    )
    assert revoked.status_code == 200, revoked.text
    assert not any((await _recorded(client, scene)).values())
    assert len(await _finding_audits(client, "exception_revoked", rule["id"])) == 3


async def test_a_group_rule_needs_a_group_admin_of_that_group(client, states_on) -> None:
    scene = await _seed(client)
    for user, code in ((scene.developer, 403), (scene.outsider, 404), (scene.viewer, 403)):
        response = await client.post(
            _group_route(scene.group_id),
            headers=_auth(user),
            json=_body(check_type="sast", rule_id="r1"),
        )
        assert response.status_code == code, (user.id, response.text)


# ---------------------------------------------------------------------------
# Asking: who, which fields, which dates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scope",
    [
        {"scope_kind": "project_rule", "check_type": "sast", "rule_id": "r1"},
        {"scope_kind": "path_pattern", "path_pattern": "tests/**"},
    ],
)
async def test_a_wider_scope_is_asked_for_by_a_group_admin(client, states_on, scope) -> None:
    scene = await _seed(client)
    refused = await _ask(client, scene.developer, scene, **scope)
    assert refused.status_code == 403, refused.text
    assert refused.json()["reason"] == "wide_scope_needs_group_admin"
    viewer = await _ask(client, scene.viewer, scene, **scope)
    assert viewer.status_code == 403, viewer.text
    assert (await _ask(client, scene.admin, scene, **scope)).status_code == 201


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"scope_kind": "finding", "rule_id": "r1"}, "scope_fields"),
        ({"scope_kind": "finding", "check_type": "iac"}, "scope_fields"),
        ({"scope_kind": "project_rule", "check_type": "sast"}, "scope_fields"),
        ({"scope_kind": "path_pattern", "path_pattern": "**"}, "path_pattern_too_wide"),
        ({"scope_kind": "path_pattern", "path_pattern": "a/*", "rule_id": "r1"}, "scope_fields"),
    ],
)
async def test_fields_a_scope_does_not_take_are_refused(client, states_on, over, reason) -> None:
    scene = await _seed(client)
    if over["scope_kind"] == "finding":
        over = {**over, "security_finding_id": str(scene.findings["src_r1"])}
    response = await _ask(client, scene.admin, scene, **over)
    assert response.status_code == 422, response.text
    assert response.json()["reason"] == reason


async def test_the_expiry_date_is_after_today_and_within_the_cap(
    client, states_on, monkeypatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_EXCEPTION_MAX_DAYS", "10")
    scene = await _seed(client)
    today = await _ask_finding(
        client, scene.developer, scene, "src_r1", expires_on=_today().isoformat()
    )
    assert today.status_code == 422, today.text
    assert today.json()["reason"] == "expiry_not_after_today"
    late = await _ask_finding(
        client,
        scene.developer,
        scene,
        "src_r1",
        expires_on=(_today() + timedelta(days=11)).isoformat(),
    )
    assert late.status_code == 422, late.text
    assert late.json()["reason"] == "expiry_beyond_cap"
    assert late.json()["latest_allowed"] == (_today() + timedelta(days=10)).isoformat()
    ok = await _ask_finding(
        client,
        scene.developer,
        scene,
        "src_r1",
        expires_on=(_today() + timedelta(days=10)).isoformat(),
    )
    assert ok.status_code == 201, ok.text

    # The cap is lowered while the request waits: it is no longer approvable.
    monkeypatch.setenv("SECURITY_FINDING_EXCEPTION_MAX_DAYS", "5")
    decided = await _decide(client, scene.admin, ok.json()["approval_id"])
    assert decided.status_code == 409, decided.text
    assert decided.json()["reason"] == "subject_state"
    assert (await _exception(client, ok.json()["id"])).status == "requested"
    assert (await _recorded(client, scene))["src_r1"] is None


async def test_one_open_exception_per_scope(client, states_on) -> None:
    scene = await _seed(client)
    first = await _ask_finding(client, scene.developer, scene, "src_r1")
    again = await _ask_finding(client, scene.admin, scene, "src_r1")
    assert again.status_code == 409, again.text
    assert (again.json()["reason"], again.json()["exception_id"]) == (
        "exception_exists",
        first.json()["id"],
    )
    # Another finding, and the same finding once the first is rejected, are fine.
    assert (await _ask_finding(client, scene.developer, scene, "tests_r1")).status_code == 201
    rejected = await _decide(client, scene.admin, first.json()["approval_id"], approve=False)
    assert rejected.status_code == 200, rejected.text
    assert (await _exception(client, first.json()["id"])).status == "rejected"
    assert (await _ask_finding(client, scene.developer, scene, "src_r1")).status_code == 201


async def test_two_identical_requests_at_once_open_one(client, states_on, monkeypatch) -> None:
    """The duplicate check waits for the scope lock: widened so both requests
    are inside the check at once, only the lock keeps the second out."""
    from services import finding_exception_service as svc

    original = svc._open_duplicate

    async def slow(session: Any, row: Any) -> Any:
        found = await original(session, row)
        await asyncio.sleep(0.5)
        return found

    monkeypatch.setattr(svc, "_open_duplicate", slow)
    scene = await _seed(client)
    answers = await asyncio.gather(
        _ask_finding(client, scene.developer, scene, "tests_r1"),
        _ask_finding(client, scene.developer2, scene, "tests_r1"),
    )
    assert sorted(a.status_code for a in answers) == [201, 409], [a.text for a in answers]


async def test_a_request_that_raced_past_the_check_answers_409(
    client, states_on, monkeypatch
) -> None:
    """The check saw no open exception, but one committed before our insert:
    the table's unique index refuses the row and the answer is the check's."""
    from services import finding_exception_service as svc

    scene = await _seed(client)
    first = await _ask_finding(client, scene.developer, scene, "src_r1")
    assert first.status_code == 201, first.text

    original = svc._open_duplicate
    calls: list[str] = []

    async def missed_once(session: Any, row: Any) -> Any:
        calls.append("check")
        if len(calls) == 1:
            return None
        return await original(session, row)

    monkeypatch.setattr(svc, "_open_duplicate", missed_once)
    raced = await _ask_finding(client, scene.developer2, scene, "src_r1")
    assert raced.status_code == 409, raced.text
    assert (raced.json()["reason"], raced.json()["exception_id"]) == (
        "exception_exists",
        first.json()["id"],
    )
    # The first call is the bypassed check; the second looks up the winner.
    assert calls == ["check", "check"]


async def test_a_request_day_the_database_reads_later_answers_422(
    client, states_on, monkeypatch
) -> None:
    """The service's day is the app clock's and requested_at the database's.
    When they straddle midnight UTC the table's CHECK refuses the expiry, and
    the answer is the service's own, not a 500."""
    from services import finding_exception_service as svc

    real_today = _today()
    monkeypatch.setattr(svc, "utc_today", lambda: real_today - timedelta(days=1))
    scene = await _seed(client)
    answer = await _ask_finding(
        client, scene.developer, scene, "src_r1", expires_on=real_today.isoformat()
    )
    assert answer.status_code == 422, answer.text
    assert answer.json()["reason"] == "expiry_not_after_today"
    from models import FindingException

    async with _factory(client)() as s:
        stored = await s.scalar(
            sa.select(sa.func.count())
            .select_from(FindingException)
            .where(FindingException.security_finding_id == scene.findings["src_r1"])
        )
    assert stored == 0


async def test_the_approver_named_has_to_be_able_to_decide(client, states_on) -> None:
    scene = await _seed(client)
    for target, reason in (
        (scene.developer2, "approval_target_ineligible"),
        (scene.outsider, "approval_target_ineligible"),
        (scene.developer, "approval_target_is_requester"),
    ):
        response = await _ask_finding(
            client, scene.developer, scene, "src_r1", approval_target_user_id=str(target.id)
        )
        assert response.status_code == 422, response.text
        assert response.json()["reason"] == reason
    named = await _ask_finding(
        client,
        scene.developer,
        scene,
        "src_r1",
        approval_target_user_id=str(scene.admin2.id),
        pauses_sla=False,
        decision_kind="compensating_control",
    )
    assert named.status_code == 201, named.text
    assert named.json()["approval_target_user_id"] == str(scene.admin2.id)
    assert (named.json()["pauses_sla"], named.json()["decision_kind"]) == (
        False,
        "compensating_control",
    )
    # Approved, the finding records it, and its clock keeps running.
    assert (await _decide(client, scene.admin2, named.json()["approval_id"])).status_code == 200
    detail = await client.get(
        f"/v1/projects/{scene.project_id}/findings/{scene.findings['src_r1']}",
        headers=_auth(scene.viewer),
    )
    assert detail.json()["active_exception_id"] == named.json()["id"]
    assert (detail.json()["effective_status"], detail.json()["sla_paused"]) == ("suppressed", False)


async def test_a_finding_of_another_project_is_not_found(client, states_on) -> None:
    scene = await _seed(client)
    other = await _ask(
        client,
        scene.admin,
        scene,
        scope_kind="finding",
        security_finding_id=str(scene.findings["child_r1"]),
    )
    assert other.status_code == 404, other.text


async def test_an_archived_project_takes_no_exception_but_its_request_can_be_rejected(
    client, states_on
) -> None:
    from models import Project

    scene = await _seed(client)
    waiting = await _ask_finding(client, scene.developer, scene, "src_r1")
    approved = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="project_rule",
        check_type="sast",
        rule_id="r1",
    )
    await _set(client, Project, scene.project_id, archived_at=datetime.now(tz=UTC))

    asked = await _ask_finding(client, scene.developer, scene, "tests_r1")
    assert asked.status_code == 409, asked.text
    assert (await _decide(client, scene.admin, waiting.json()["approval_id"])).status_code == 409
    revoke = await client.post(
        _project_route(scene, f"/{approved['id']}/revoke"),
        headers=_auth(scene.admin),
        json={"reason": "no longer"},
    )
    assert revoke.status_code == 409, revoke.text
    # A developer who did not ask hears the grade first.
    stranger = await client.post(
        _project_route(scene, f"/{approved['id']}/revoke"),
        headers=_auth(scene.developer2),
        json={"reason": "no longer"},
    )
    assert stranger.status_code == 403, stranger.text
    rejected = await _decide(client, scene.admin, waiting.json()["approval_id"], approve=False)
    assert rejected.status_code == 200, rejected.text


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


async def test_the_project_list_pages_filters_and_hides(client, states_on) -> None:
    scene = await _seed(client)
    for name in ("src_r1", "tests_r1", "infra_iac"):
        assert (await _ask_finding(client, scene.developer, scene, name)).status_code == 201
    first = await client.get(
        _project_route(scene), params={"limit": 2}, headers=_auth(scene.viewer)
    )
    assert first.status_code == 200, first.text
    assert len(first.json()["items"]) == 2 and first.json()["next_cursor"]
    rest = await client.get(
        _project_route(scene),
        params={"limit": 2, "cursor": first.json()["next_cursor"]},
        headers=_auth(scene.viewer),
    )
    seen = [i["id"] for i in first.json()["items"] + rest.json()["items"]]
    assert len(seen) == len(set(seen)) == 3 and rest.json()["next_cursor"] is None
    none = await client.get(
        _project_route(scene), params={"status": "approved"}, headers=_auth(scene.viewer)
    )
    assert none.json()["items"] == []
    bad = await client.get(
        _project_route(scene), params={"cursor": "bm9wZQ"}, headers=_auth(scene.viewer)
    )
    assert bad.status_code == 422, bad.text
    outsider = await client.get(_project_route(scene), headers=_auth(scene.outsider))
    assert outsider.status_code == 404, outsider.text
    other = await client.get(
        f"/v1/projects/{scene.child_project_id}/finding-exceptions/{seen[0]}",
        headers=_auth(scene.admin),
    )
    assert other.status_code == 404, other.text


async def test_a_finding_exception_names_its_finding(client, states_on) -> None:
    """The screens show the advisory or rule and the package, not an id prefix:
    the request answer, the list, one exception and the approval queue carry
    them for a `finding` scope; a rule scope names its rule itself."""
    from models import SecurityFinding

    scene = await _seed(client)
    await _set(
        client,
        SecurityFinding,
        scene.findings["src_r1"],
        vulnerability_ref="CVE-2026-1111",
        package_purl="pkg:npm/lodash@4.17.20",
    )
    opened = await _ask_finding(client, scene.developer, scene, "src_r1")
    assert opened.status_code == 201, opened.text
    named = {
        "subject_ref": "CVE-2026-1111",
        "subject_package_purl": "pkg:npm/lodash@4.17.20",
        "subject_location": "src/a.py",
    }
    assert {k: opened.json()[k] for k in named} == named

    listed = await client.get(_project_route(scene), headers=_auth(scene.viewer))
    assert {k: listed.json()["items"][0][k] for k in named} == named
    one = await client.get(
        _project_route(scene, f"/{opened.json()['id']}"), headers=_auth(scene.viewer)
    )
    assert {k: one.json()[k] for k in named} == named

    # The queue reads the finding of the exception, as it reads one of a status change.
    queue = await client.get(APPROVALS, headers=_auth(scene.admin))
    row = next(i for i in queue.json()["items"] if i["id"] == opened.json()["approval_id"])
    assert row["subject_ref"] == "CVE-2026-1111"
    assert row["subject_package_purl"] == "pkg:npm/lodash@4.17.20"
    assert row["subject_location"] == "src/a.py"
    assert (row["check_type"], row["severity"]) == ("sast", "high")

    wide = await _ask(
        client, scene.admin, scene, scope_kind="project_rule", check_type="sast", rule_id="r1"
    )
    assert wide.status_code == 201, wide.text
    assert (wide.json()["subject_ref"], wide.json()["subject_package_purl"]) == (None, None)
    queue = await client.get(APPROVALS, headers=_auth(scene.admin2))
    row = next(i for i in queue.json()["items"] if i["id"] == wide.json()["approval_id"])
    assert row["subject_ref"] == "r1"


async def test_the_list_filters_by_one_finding(client, states_on) -> None:
    """``security_finding_id`` narrows the project list to one finding's
    exceptions (4-22b), so a screen finds the one waiting for a decision
    without paging the whole queue. It reads under the list's own rules."""
    scene = await _seed(client)
    first = await _ask_finding(client, scene.developer, scene, "src_r1")
    second = await _ask_finding(client, scene.developer, scene, "sca_pkg")
    wide = await _ask(
        client, scene.admin, scene, scope_kind="project_rule", check_type="sast", rule_id="r1"
    )
    assert {r.status_code for r in (first, second, wide)} == {201}

    async def ids(user: Any, finding: str, extra: str = "") -> list[str]:
        response = await client.get(
            _project_route(scene) + f"?security_finding_id={scene.findings[finding]}{extra}",
            headers=_auth(user),
        )
        assert response.status_code == 200, response.text
        return [item["id"] for item in response.json()["items"]]

    assert await ids(scene.viewer, "src_r1") == [first.json()["id"]]
    assert await ids(scene.viewer, "sca_pkg") == [second.json()["id"]]
    assert await ids(scene.viewer, "src_r1", "&status=approved") == []
    # A finding nobody asked about has none, and the wide rule (no finding) is not it.
    assert await ids(scene.viewer, "src_r1", "&status=rejected") == []
    # The same authorization as the list: a stranger hears 404, a bad id 422.
    stranger = await client.get(
        _project_route(scene) + f"?security_finding_id={scene.findings['src_r1']}",
        headers=_auth(scene.outsider),
    )
    assert stranger.status_code == 404
    bad = await client.get(
        _project_route(scene) + "?security_finding_id=not-a-uuid", headers=_auth(scene.viewer)
    )
    assert bad.status_code == 422
    # Without the filter all three are there.
    everything = await client.get(_project_route(scene), headers=_auth(scene.viewer))
    assert len(everything.json()["items"]) == 3


# ---------------------------------------------------------------------------
# Locks: a revocation and an approval wait for an upload, boundedly
# ---------------------------------------------------------------------------


async def _hold_judgment_lock(
    client: AsyncClient, project_id: uuid.UUID, gate: str, ready: asyncio.Event, seconds: float
) -> None:
    from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL, _judgment_lock_params

    async with _factory(client)() as s:
        await s.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, gate))
        ready.set()
        await asyncio.sleep(seconds)
        await s.commit()


@pytest.mark.parametrize("path", ["revoke", "approve"])
async def test_an_upload_being_judged_answers_busy_in_time(
    client, states_on, monkeypatch, path: str
) -> None:
    from services import finding_approval_service, finding_exception_service

    for module in (finding_approval_service, finding_exception_service):
        monkeypatch.setattr(module, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene = await _seed(client)
    # A path pattern over every gate: its approval and revocation lock six pairs.
    if path == "revoke":
        exception = await _approved(
            client,
            scene.admin,
            scene.admin2,
            scene,
            scope_kind="path_pattern",
            path_pattern="tests/**",
        )
    else:
        opened = await _ask(
            client, scene.admin, scene, scope_kind="path_pattern", path_pattern="tests/**"
        )
        exception = opened.json()
    ready = asyncio.Event()

    waited: list[float] = []

    async def act() -> Any:
        await ready.wait()
        started = asyncio.get_running_loop().time()
        try:
            if path == "revoke":
                return await client.post(
                    _project_route(scene, f"/{exception['id']}/revoke"),
                    headers=_auth(scene.admin),
                    json={"reason": "no longer needed"},
                )
            return await _decide(client, scene.admin2, exception["approval_id"])
        finally:
            waited.append(asyncio.get_running_loop().time() - started)

    _, response = await asyncio.gather(
        _hold_judgment_lock(client, scene.project_id, "iac", ready, 4.0), act()
    )
    # Given up at the one-second deadline, not when the upload let go.
    assert waited[0] < 2.5, waited
    assert response.status_code == 503, response.text
    assert response.json()["reason"] == "subject_busy"
    if path == "revoke":
        assert response.headers["Retry-After"] == "5"
    # Nothing was written.
    status = (await _exception(client, exception["id"])).status
    assert status == ("approved" if path == "revoke" else "requested")


def _slowly(monkeypatch: pytest.MonkeyPatch, seconds: float) -> list[uuid.UUID]:
    """Every pair takes ``seconds`` longer to calculate; the pairs calculated."""
    from services import finding_exception_apply

    calculate = finding_exception_apply.recompute_pair
    done: list[uuid.UUID] = []

    def slow(session: Any, project_id: uuid.UUID, *args: Any, **kwargs: Any) -> Any:
        time.sleep(seconds)
        done.append(project_id)
        return calculate(session, project_id, *args, **kwargs)

    monkeypatch.setattr(finding_exception_apply, "recompute_pair", slow)
    return done


async def _group_rule(client: AsyncClient, scene: Scene) -> dict[str, Any]:
    """A rule over two projects, asked for and not decided."""
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    assert opened.status_code == 201, opened.text
    rule: dict[str, Any] = opened.json()
    return rule


async def _revoke_rule(client: AsyncClient, scene: Scene, rule: dict[str, Any]) -> Any:
    return await client.post(
        _group_route(scene.group_id, f"/{rule['id']}/revoke"),
        headers=_auth(scene.admin),
        json={"reason": "no longer needed"},
    )


async def test_a_long_calculation_does_not_answer_busy(client, states_on, monkeypatch) -> None:
    """Nobody holds a lock. The calculation alone takes longer than the limit
    of the wait for one, on the approval and on the revocation."""
    from services import finding_approval_service, finding_exception_service

    for module in (finding_approval_service, finding_exception_service):
        monkeypatch.setattr(module, "security_finding_api_lock_timeout_seconds", lambda: 1)
    scene = await _seed(client)
    rule = await _group_rule(client, scene)
    done = _slowly(monkeypatch, 1.1)
    decided = await _decide(client, scene.admin2, rule["approval_id"])
    assert decided.status_code == 200, decided.text
    revoked = await _revoke_rule(client, scene, rule)
    assert revoked.status_code == 200, revoked.text
    assert len(done) == 4


async def test_an_approval_that_holds_its_locks_too_long_is_taken_back(
    client, states_on, monkeypatch
) -> None:
    """The first project is calculated and written, the second is not begun."""
    from services import finding_exception_service

    scene = await _seed(client)
    rule = await _group_rule(client, scene)
    # The clock jumps past the limit after the first pair, however slow the
    # server is before it.
    real = time.monotonic
    done = _slowly(monkeypatch, 0)
    clock = SimpleNamespace(monotonic=lambda: real() + 1000 * len(done))
    monkeypatch.setattr(finding_exception_service, "time", clock)
    refused = await _decide(client, scene.admin2, rule["approval_id"])
    assert refused.status_code == 503, refused.text
    assert (refused.json()["reason"], refused.json()["type"]) == ("subject_busy", "about:blank")
    assert "narrower" in refused.json()["detail"]
    assert "Retry-After" not in refused.headers
    assert len(done) == 1
    assert (await _exception(client, rule["id"])).status == "requested"
    assert not any((await _recorded(client, scene)).values())
    assert await _finding_audits(client, "exception_approved", rule["id"]) == []

    # The request is still open. Once approved, revoking it has no such limit:
    # refusing that would leave the exception in force.
    monkeypatch.setattr(finding_exception_service, "time", time)
    decided = await _decide(client, scene.admin2, rule["approval_id"])
    assert decided.status_code == 200, decided.text
    done.clear()
    monkeypatch.setattr(finding_exception_service, "time", clock)
    revoked = await _revoke_rule(client, scene, rule)
    assert revoked.status_code == 200, revoked.text
    assert len(done) == 2
    assert not any((await _recorded(client, scene)).values())


async def test_the_limit_of_an_approval_counts_from_its_first_lock(
    client, states_on, monkeypatch
) -> None:
    """The locks are taken before the request is checked, so that time counts."""
    from services import finding_exception_service

    scene = await _seed(client)
    rule = await _group_rule(client, scene)
    monkeypatch.setattr(finding_exception_service, "APPROVAL_HOLD_LIMIT_SECONDS", 1)
    check = finding_exception_service.approval_expiry_problem

    def slow_check(exception: Any) -> Any:
        time.sleep(1.1)
        return check(exception)

    monkeypatch.setattr(finding_exception_service, "approval_expiry_problem", slow_check)
    done = _slowly(monkeypatch, 0)
    refused = await _decide(client, scene.admin2, rule["approval_id"])
    assert refused.status_code == 503, refused.text
    assert "narrower" in refused.json()["detail"]
    assert done == []


async def test_an_exception_past_its_day_is_not_applied_anew(client, states_on) -> None:
    """Between the last day and the sweep, a recomputation drops it."""
    from core.db import sync_session_scope
    from models import FindingException
    from services.finding_exception_apply import recompute_pair

    scene = await _seed(client)
    rule = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="project_rule",
        check_type="sast",
        rule_id="r1",
    )
    await _set(
        client,
        FindingException,
        rule["id"],
        expires_on=_today() - timedelta(days=1),
        requested_at=datetime.now(tz=UTC) - timedelta(days=2),
    )
    with sync_session_scope() as session:
        changes = recompute_pair(session, scene.project_id, "sast", today=_today())
        session.commit()
    assert {c.previous for c in changes} == {uuid.UUID(rule["id"])}
    assert {c.current for c in changes} == {None}
    assert (await _exception(client, rule["id"])).status == "approved"


# ---------------------------------------------------------------------------
# Secondary source (R14, 2a-13): the gate is judged on the portal's own scan
# ---------------------------------------------------------------------------


async def _pin(client: AsyncClient, scene: Scene, source: str) -> None:
    from models import ProjectSecurityCheckSetting

    async with _factory(client)() as s:
        s.add(
            ProjectSecurityCheckSetting(
                project_id=scene.project_id,
                check_type="sca",
                not_applicable=False,
                baseline_source=source,
                baseline_source_origin="pinned",
                baseline_source_reason="the portal scans this project",
                baseline_source_changed_at=datetime.now(tz=UTC),
            )
        )
        await s.commit()


async def test_a_finding_of_a_secondary_gate_takes_no_exception(client, states_on) -> None:
    scene = await _seed(client)
    await _pin(client, scene, "self_scan")

    refused = await _ask_finding(client, scene.developer, scene, "sca_pkg")
    assert refused.status_code == 409, refused.text
    assert refused.json()["reason"] == "secondary_source"
    assert refused.json()["type"].endswith("/finding-exception-secondary-source")
    # Permission first: a stranger hears 404, a viewer 403.
    assert (await _ask_finding(client, scene.outsider, scene, "sca_pkg")).status_code == 404
    assert (await _ask_finding(client, scene.viewer, scene, "sca_pkg")).status_code == 403
    # Another gate of the same project is unaffected.
    assert (await _ask_finding(client, scene.developer, scene, "src_r1")).status_code == 201


async def test_an_exception_asked_before_the_gate_turned_secondary_is_not_approved(
    client, states_on
) -> None:
    scene = await _seed(client)
    opened = await _ask_finding(client, scene.developer, scene, "sca_pkg")
    assert opened.status_code == 201, opened.text
    await _pin(client, scene, "self_scan")

    decided = await _decide(client, scene.admin, opened.json()["approval_id"])
    assert decided.status_code == 409, decided.text
    assert decided.json()["type"].endswith("/finding-exception-secondary-source")
    assert decided.json()["reason"] == "subject_state"
    assert (await _exception(client, opened.json()["id"])).status == "requested"
    assert (await _recorded(client, scene))["sca_pkg"] is None
    # It can still be rejected.
    rejected = await _decide(client, scene.admin, opened.json()["approval_id"], approve=False)
    assert rejected.status_code == 200, rejected.text


async def test_a_wide_exception_records_nothing_on_a_secondary_gate(client, states_on) -> None:
    scene = await _seed(client)
    await _pin(client, scene, "self_scan")
    every = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="path_pattern",
        path_pattern="deps/**",
    )
    assert (await _recorded(client, scene))["sca_pkg"] is None

    # The gate becomes the baseline again: the exception is recorded at once.
    switched = await client.put(
        f"/v1/projects/{scene.project_id}/security-checks/sca/baseline-source",
        headers=_auth(scene.admin),
        json={"baseline_source": "sarif_upload", "reason": "CI uploads are the baseline now"},
    )
    assert switched.status_code == 200, switched.text
    assert (await _recorded(client, scene))["sca_pkg"] == uuid.UUID(every["id"])
    audits = await _finding_audits_by_cause(client, "baseline_source_switched", scene)
    assert [a.target_id for a in audits] == [str(scene.findings["sca_pkg"])]

    # And back: secondary again (a portal scan exists), the finding records none.
    from models import Project
    from tests._helpers import make_scan

    async with _factory(client)() as s:
        project = await s.get(Project, scene.project_id)
        await make_scan(s, project=project, kind="source", status="succeeded")
    back = await client.put(
        f"/v1/projects/{scene.project_id}/security-checks/sca/baseline-source",
        headers=_auth(scene.admin),
        json={"baseline_source": "self_scan", "reason": "the portal scans it again"},
    )
    assert back.status_code == 200, back.text
    assert (await _recorded(client, scene))["sca_pkg"] is None


async def _finding_audits_by_cause(client: AsyncClient, cause: str, scene: Scene) -> list[Any]:
    from models import AuditLog

    async with _factory(client)() as s:
        rows = await s.execute(
            sa.select(AuditLog).where(
                AuditLog.target_table == "security_findings",
                AuditLog.diff["cause"].astext == cause,
                AuditLog.target_id.in_([str(f) for f in scene.findings.values()]),
            )
        )
        return list(rows.scalars())


async def test_the_sweep_leaves_an_exception_that_is_no_longer_due(client, states_on) -> None:
    """Listed as due, then not due under the lock (or revoked): left alone."""
    from core.db import sync_session_scope
    from services.finding_exception_expiry import expire_one

    scene = await _seed(client)
    rule = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="project_rule",
        check_type="sast",
        rule_id="r1",
    )
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        # Its last day is today: still in force.
        assert expire_one(session, uuid.UUID(rule["id"]), today=_today(), now=now) is None
        session.commit()
    assert (await _exception(client, rule["id"])).status == "approved"
    assert (await _recorded(client, scene))["tests_r1"] == uuid.UUID(rule["id"])


async def test_the_approval_queue_takes_no_request_for_a_secondary_finding(
    client, states_on
) -> None:
    """The generic request route refuses it too, not only the exceptions route."""
    from models import FindingException

    scene = await _seed(client)
    await _pin(client, scene, "self_scan")
    async with _factory(client)() as s:
        row = FindingException(
            project_id=scene.project_id,
            scope_kind="finding",
            check_type="sca",
            security_finding_id=scene.findings["sca_pkg"],
            justification=JUSTIFICATION,
            decision_kind="accept",
            requested_by_user_id=scene.developer.id,
            expires_on=_today() + timedelta(days=5),
        )
        s.add(row)
        await s.commit()
        exception_id = row.id
    asked = await client.post(
        APPROVALS,
        headers=_auth(scene.developer),
        json={
            "exception_id": str(exception_id),
            "target_status": "approved",
            "justification": JUSTIFICATION,
        },
    )
    assert asked.status_code == 409, asked.text
    assert asked.json()["type"].endswith("/finding-exception-secondary-source")


# ---------------------------------------------------------------------------
# Security review follow-ups (M1, S3, S4, N6, N7, S2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cascade", [True, False])
async def test_a_group_rule_follows_the_group_cascade(
    client, states_on, monkeypatch, cascade: bool
) -> None:
    """M1: with GROUP_CASCADE_ENABLED off, a group rule stays in its group."""
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true" if cascade else "false")
    scene = await _seed(client)
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    assert opened.status_code == 201, opened.text
    rule = opened.json()
    assert (await _decide(client, scene.admin2, rule["approval_id"])).status_code == 200

    covered = {k for k, v in (await _recorded(client, scene)).items() if v is not None}
    expected = {"src_r1", "tests_r1"} | ({"child_r1"} if cascade else set())
    assert covered == expected
    own = await client.get(
        _group_route(scene.group_id, f"/{rule['id']}"), headers=_auth(scene.admin)
    )
    assert own.json()["covered_finding_count"] == len(expected)

    # What the child group and its project see.
    from_child = await client.get(_group_route(scene.child_id), headers=_auth(scene.child_viewer))
    assert from_child.status_code == 200, from_child.text
    from_project = await client.get(
        f"/v1/projects/{scene.child_project_id}/finding-exceptions",
        headers=_auth(scene.child_viewer),
    )
    visible = [i["id"] for i in from_project.json()["items"]]
    if cascade:
        assert [i["id"] for i in from_child.json()["items"]] == [rule["id"]]
        assert visible == [rule["id"]]
    else:
        assert from_child.json()["items"] == []
        assert visible == []
        hidden = await client.get(
            f"/v1/projects/{scene.child_project_id}/finding-exceptions/{rule['id']}",
            headers=_auth(scene.child_viewer),
        )
        assert hidden.status_code == 404, hidden.text


async def test_a_group_list_counts_only_the_findings_of_the_group_asked_about(
    client, states_on
) -> None:
    """S4: read from the child group, the parent's rule counts the child's
    findings only, not the parent project's."""
    scene = await _seed(client)
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    rule = opened.json()
    assert (await _decide(client, scene.admin2, rule["approval_id"])).status_code == 200
    from_child = await client.get(_group_route(scene.child_id), headers=_auth(scene.child_viewer))
    assert [(i["id"], i["covered_finding_count"]) for i in from_child.json()["items"]] == [
        (rule["id"], 1)
    ]
    one = await client.get(
        _group_route(scene.child_id, f"/{rule['id']}"), headers=_auth(scene.child_viewer)
    )
    assert one.json()["covered_finding_count"] == 1
    whole = await client.get(_group_route(scene.group_id), headers=_auth(scene.admin))
    assert [i["covered_finding_count"] for i in whole.json()["items"]] == [3]


async def test_an_exception_past_its_day_no_longer_hides_a_finding(client, states_on) -> None:
    """S3: approved, recorded, its day passed, the sweep has not run."""
    from models import FindingException

    scene = await _seed(client)
    own = await _approved(
        client,
        scene.developer,
        scene.admin,
        scene,
        scope_kind="finding",
        security_finding_id=str(scene.findings["src_r1"]),
    )
    await _set(
        client,
        FindingException,
        own["id"],
        expires_on=_today() - timedelta(days=1),
        requested_at=datetime.now(tz=UTC) - timedelta(days=2),
    )
    assert (await _recorded(client, scene))["src_r1"] == uuid.UUID(own["id"])

    detail = await client.get(
        f"/v1/projects/{scene.project_id}/findings/{scene.findings['src_r1']}",
        headers=_auth(scene.viewer),
    )
    body = detail.json()
    assert (body["effective_status"], body["sla_paused"]) == ("new", False)
    assert (body["active_exception_id"], body["exception_expires_on"]) == (None, None)
    excepted = await client.get(
        f"/v1/projects/{scene.project_id}/findings",
        params={"excepted": "true"},
        headers=_auth(scene.viewer),
    )
    assert excepted.json()["items"] == []
    not_excepted = await client.get(
        f"/v1/projects/{scene.project_id}/findings",
        params={"excepted": "false"},
        headers=_auth(scene.viewer),
    )
    assert str(scene.findings["src_r1"]) in {i["id"] for i in not_excepted.json()["items"]}


async def test_an_archived_projects_findings_record_no_exception(client, states_on) -> None:
    """N6: a group rule approved while a project is archived skips it."""
    from models import Project

    scene = await _seed(client)
    await _set(client, Project, scene.child_project_id, archived_at=datetime.now(tz=UTC))
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    assert (await _decide(client, scene.admin2, opened.json()["approval_id"])).status_code == 200
    recorded = await _recorded(client, scene)
    assert recorded["child_r1"] is None
    assert recorded["src_r1"] == uuid.UUID(opened.json()["id"])


async def test_expiry_tells_only_people_who_can_still_see_the_project(
    client, states_on, monkeypatch
) -> None:
    """N7: the requester left the group; the approver and admins are told."""
    from models import FindingException, Membership

    scene = await _seed(client)
    own = await _approved(
        client,
        scene.developer,
        scene.admin,
        scene,
        scope_kind="finding",
        security_finding_id=str(scene.findings["src_r1"]),
    )
    async with _factory(client)() as s:
        await s.execute(
            sa.delete(Membership).where(
                Membership.user_id == scene.developer.id, Membership.team_id == scene.group_id
            )
        )
        await s.commit()
    await _set(
        client,
        FindingException,
        own["id"],
        expires_on=_today() - timedelta(days=1),
        requested_at=datetime.now(tz=UTC) - timedelta(days=2),
    )
    sent: list[dict[str, Any]] = []
    _capture_notifications(monkeypatch, sent)
    from tasks.security_finding_exception_expiry import security_finding_exception_expiry_task

    assert security_finding_exception_expiry_task.run()["failed"] == 0
    recipients = {n["user_id"] for n in sent if n["in_app_target_id"] == own["id"]}
    assert recipients == {str(scene.admin.id), str(scene.admin2.id)}


async def test_revoking_and_a_source_change_at_once_do_not_deadlock(client, states_on) -> None:
    """S2: a revocation over every gate and a baseline source change on the
    same project take the judgment locks in the same order; both finish."""
    from models import Project
    from tests._helpers import make_scan

    scene = await _seed(client)
    async with _factory(client)() as s:
        project = await s.get(Project, scene.project_id)
        await make_scan(s, project=project, kind="source", status="succeeded")
    sources = ["self_scan", "sarif_upload"] * 3
    for round_, source in enumerate(sources):
        exception = await _approved(
            client,
            scene.admin,
            scene.admin2,
            scene,
            scope_kind="path_pattern",
            path_pattern=f"deps{round_}/**",
        )
        revoke, switch = await asyncio.gather(
            client.post(
                _project_route(scene, f"/{exception['id']}/revoke"),
                headers=_auth(scene.admin),
                json={"reason": "no longer needed"},
            ),
            client.put(
                f"/v1/projects/{scene.project_id}/security-checks/sca/baseline-source",
                headers=_auth(scene.admin2),
                json={"baseline_source": source, "reason": f"round {round_}"},
            ),
        )
        assert revoke.status_code == 200, revoke.text
        assert switch.status_code == 200, switch.text


async def test_turning_the_cascade_off_narrows_a_group_rules_reach(
    client, states_on, monkeypatch
) -> None:
    """M1: recorded with the cascade on; with it off, the group counts its own
    projects only, and the next recomputation of the child's gate clears it."""
    from core.db import sync_session_scope
    from services.finding_exception_apply import recompute_pair

    scene = await _seed(client)
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    rule = opened.json()
    assert (await _decide(client, scene.admin2, rule["approval_id"])).status_code == 200
    assert (await _recorded(client, scene))["child_r1"] == uuid.UUID(rule["id"])

    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    own = await client.get(
        _group_route(scene.group_id, f"/{rule['id']}"), headers=_auth(scene.admin)
    )
    assert own.json()["covered_finding_count"] == 2
    with sync_session_scope() as session:
        recompute_pair(session, scene.child_project_id, "sast", today=_today())
        session.commit()
    assert (await _recorded(client, scene))["child_r1"] is None


@pytest.mark.parametrize("path", ["revoke", "approve"])
async def test_an_exception_waits_for_judgment_locks_holding_no_row(
    client, states_on, path: str
) -> None:
    """S2: while it waits for an upload's judgment lock, a revocation or an
    approval of an exception over every gate holds neither the exception row
    nor the project row, so a baseline source change (judgment lock, then the
    project row) cannot deadlock with it."""
    from models import FindingException, Project

    scene = await _seed(client)
    if path == "revoke":
        exception = await _approved(
            client,
            scene.admin,
            scene.admin2,
            scene,
            scope_kind="path_pattern",
            path_pattern="deps/**",
        )
    else:
        exception = (
            await _ask(
                client, scene.admin, scene, scope_kind="path_pattern", path_pattern="deps/**"
            )
        ).json()
    ready = asyncio.Event()
    probes: dict[str, bool] = {}

    async def act() -> Any:
        await ready.wait()
        if path == "revoke":
            return await client.post(
                _project_route(scene, f"/{exception['id']}/revoke"),
                headers=_auth(scene.admin),
                json={"reason": "no longer needed"},
            )
        return await _decide(client, scene.admin2, exception["approval_id"])

    async def probe() -> None:
        await ready.wait()
        await asyncio.sleep(1.0)  # the request is now waiting for the iac lock
        for name, model, row_id in (
            ("exception", FindingException, uuid.UUID(exception["id"])),
            ("project", Project, scene.project_id),
        ):
            async with _factory(client)() as s:
                try:
                    await s.execute(
                        sa.select(model.id).where(model.id == row_id).with_for_update(nowait=True)
                    )
                    probes[name] = True
                except sa.exc.DBAPIError:
                    probes[name] = False
                await s.rollback()

    _, response, _ = await asyncio.gather(
        _hold_judgment_lock(client, scene.project_id, "iac", ready, 2.5), act(), probe()
    )
    assert probes == {"exception": True, "project": True}
    assert response.status_code == 200, response.text


async def _expired_path_exception(client: AsyncClient, scene: Scene) -> dict[str, Any]:
    from models import FindingException

    exception = await _approved(
        client,
        scene.admin,
        scene.admin2,
        scene,
        scope_kind="path_pattern",
        path_pattern="deps/**",
    )
    await _set(
        client,
        FindingException,
        exception["id"],
        expires_on=_today() - timedelta(days=1),
        requested_at=datetime.now(tz=UTC) - timedelta(days=2),
    )
    found: dict[str, Any] = exception
    return found


async def test_the_expiry_sweep_waits_for_judgment_locks_holding_no_row(client, states_on) -> None:
    """SF-1: the sweep takes every pair lock before the exception row."""
    from core.db import sync_session_scope
    from models import FindingException, Project
    from services.finding_exception_expiry import expire_one

    scene = await _seed(client)
    exception = await _expired_path_exception(client, scene)
    ready = asyncio.Event()
    probes: dict[str, bool] = {}

    def sweep() -> Any:
        with sync_session_scope() as session:
            done = expire_one(
                session, uuid.UUID(exception["id"]), today=_today(), now=datetime.now(tz=UTC)
            )
            session.commit()
            return done

    async def act() -> Any:
        await ready.wait()
        return await asyncio.to_thread(sweep)

    async def probe() -> None:
        await ready.wait()
        await asyncio.sleep(1.0)
        for name, model, row_id in (
            ("exception", FindingException, uuid.UUID(exception["id"])),
            ("project", Project, scene.project_id),
        ):
            async with _factory(client)() as s:
                try:
                    await s.execute(
                        sa.select(model.id).where(model.id == row_id).with_for_update(nowait=True)
                    )
                    probes[name] = True
                except sa.exc.DBAPIError:
                    probes[name] = False
                await s.rollback()

    _, expired, _ = await asyncio.gather(
        _hold_judgment_lock(client, scene.project_id, "iac", ready, 2.5), act(), probe()
    )
    assert probes == {"exception": True, "project": True}
    assert expired is not None
    assert (await _exception(client, exception["id"])).status == "expired"


async def test_a_busy_pair_leaves_the_exception_for_the_next_sweep(
    client, states_on, monkeypatch
) -> None:
    """SF-1: a lock wait that runs out is not a failure; the row stays approved."""
    from services import finding_exception_expiry
    from tasks.security_finding_exception_expiry import security_finding_exception_expiry_task

    scene = await _seed(client)
    exception = await _expired_path_exception(client, scene)
    monkeypatch.setattr(finding_exception_expiry, "WORKER_LOCK_TIMEOUT_SECONDS", 1)
    _capture_notifications(monkeypatch, [])
    ready = asyncio.Event()

    async def run() -> Any:
        await ready.wait()
        return await asyncio.to_thread(security_finding_exception_expiry_task.run)

    _, summary = await asyncio.gather(
        _hold_judgment_lock(client, scene.project_id, "iac", ready, 3.0), run()
    )
    assert summary["busy"] >= 1 and summary["failed"] == 0, summary
    assert (await _exception(client, exception["id"])).status == "approved"
    again = security_finding_exception_expiry_task.run()
    assert again["failed"] == 0
    assert (await _exception(client, exception["id"])).status == "expired"


async def test_a_raced_request_whose_winner_is_gone_still_answers_409(
    client, states_on, monkeypatch
) -> None:
    """SF-2: the unique index refused the row, and the re-read finds nothing
    (the winner closed meanwhile): 409 without an id, never a 500."""
    from services import finding_exception_service as svc

    scene = await _seed(client)
    first = await _ask_finding(client, scene.developer, scene, "src_r1")
    assert first.status_code == 201, first.text

    async def never(session: Any, row: Any) -> Any:
        return None

    monkeypatch.setattr(svc, "_open_duplicate", never)
    raced = await _ask_finding(client, scene.developer2, scene, "src_r1")
    assert raced.status_code == 409, raced.text
    assert raced.json()["reason"] == "exception_exists"
    assert "exception_id" not in raced.json()


async def test_a_restored_project_records_the_exceptions_that_cover_it(client, states_on) -> None:
    """Note-3: archived, a group rule skipped it; restored through the API, the
    rule is recorded at once, with one audit row per finding."""
    from models import Project, Team

    scene = await _seed(client)
    async with _factory(client)() as s:
        # Restoring needs the role in the project's own group.
        child = await s.get(Team, scene.child_id)
        await make_membership(s, user=scene.admin, team=child, role="group_admin")
    await _set(client, Project, scene.child_project_id, archived_at=datetime.now(tz=UTC))
    opened = await client.post(
        _group_route(scene.group_id),
        headers=_auth(scene.admin),
        json=_body(check_type="sast", rule_id="r1"),
    )
    rule = opened.json()
    assert (await _decide(client, scene.admin2, rule["approval_id"])).status_code == 200
    assert (await _recorded(client, scene))["child_r1"] is None

    restored = await client.patch(
        f"/v1/projects/{scene.child_project_id}",
        headers=_auth(scene.admin),
        json={"archived": False},
    )
    assert restored.status_code == 200, restored.text
    assert (await _recorded(client, scene))["child_r1"] == uuid.UUID(rule["id"])
    from models import AuditLog

    async with _factory(client)() as s:
        rows = (
            (
                await s.execute(
                    sa.select(AuditLog).where(
                        AuditLog.target_table == "security_findings",
                        AuditLog.target_id == str(scene.findings["child_r1"]),
                        AuditLog.diff["cause"].astext == "project_restored",
                    )
                )
            )
            .scalars()
            .all()
        )
    assert [r.actor_user_id for r in rows] == [scene.admin.id]
