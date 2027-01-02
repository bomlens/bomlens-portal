# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The security check findings SLA on PostgreSQL (unit 2a-12).

Real routes, tasks and services; assertions read committed rows through a
session that did not write them (hardening rule 6). What it pins:

* the SQL ``due_on`` equals the Python twin for every gate and severity,
  with and without overrides and earlier pauses (rule 2);
* the lifecycle (rule 5): new, a deadline, an exception that pauses it,
  the exception's expiry giving the days back, overdue, the sweep's alert,
  and ``fixed``;
* the refresh task fills deadlines and a second pass writes nothing (R9);
* what the sweep leaves out: the secondary source (R14), an archived
  project, a paused clock, a closed finding, a deadline outside the window,
  and the people who cannot see the project;
* the ``sla`` filter and the ``overdue`` field of the list.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

from core.config import security_finding_sla_days
from core.db import sync_session_scope
from core.security import create_access_token
from models import (
    FindingException,
    ProjectSecurityCheckSetting,
    SecurityFinding,
    Team,
    User,
)
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.task_run import TASK_RUN_OUTCOME_VALUES, TaskRun
from services import security_finding_sla as sla
from services.due_date import security_finding_due_on
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

APPROVALS = "/v1/transition-approvals"
JUSTIFICATION = "Compensated by the input validation in front of it"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    for check in CHECK_TYPE_VALUES:
        for severity in sla.SLA_SEVERITIES:
            monkeypatch.delenv(
                f"SECURITY_FINDING_SLA_DAYS_{check.upper()}_{severity.upper()}", raising=False
            )
    for severity in sla.SLA_SEVERITIES:
        monkeypatch.delenv(f"VULN_SLA_DAYS_{severity.upper()}", raising=False)


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    import tasks.notify

    sink: list[dict[str, Any]] = []

    def delay(kind: str, context: Any, channels: Any, recipients: Any, **kwargs: Any) -> None:
        sink.append({"kind": kind, "channels": channels, **kwargs})

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", delay)
    return sink


def _factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    return _ensure_state(client._transport.app)  # type: ignore[attr-defined]


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


def _today() -> date:
    return datetime.now(tz=UTC).date()


def _noon(day: date) -> datetime:
    return datetime.combine(day, time(12), tzinfo=UTC)


@dataclass
class Scene:
    group_id: uuid.UUID
    project_id: uuid.UUID
    archived_id: uuid.UUID
    admin: User
    admin2: User
    developer: User
    viewer: User
    parent_viewer: User
    outsider: User
    inactive: User
    robot: User


async def _scene(client: AsyncClient) -> Scene:
    async with _factory(client)() as s:
        org = await make_organization(s)
        parent = await make_team(s, organization=org)
        group = await make_team(s, organization=org, parent=parent)
        other = await make_team(s, organization=org)
        people: dict[str, User] = {}
        for name, team, role, extra in (
            ("admin", group, "group_admin", {}),
            ("admin2", group, "group_admin", {}),
            ("developer", group, "developer", {}),
            ("viewer", group, "viewer", {}),
            ("parent_viewer", parent, "viewer", {}),
            ("outsider", other, "group_admin", {}),
            ("inactive", group, "developer", {"is_active": False}),
            ("robot", group, "developer", {}),
        ):
            people[name] = await make_user(s, **extra)
            await make_membership(s, user=people[name], team=team, role=role)
        await s.execute(
            sa.update(User).where(User.id == people["robot"].id).values(is_service_account=True)
        )
        project = await make_project(s, team=group)
        archived = await make_project(s, team=group, archived=True)
        await s.commit()
    return Scene(group_id=group.id, project_id=project.id, archived_id=archived.id, **people)


async def _finding(
    client: AsyncClient,
    project_id: uuid.UUID,
    *,
    check_type: str = "sast",
    severity: str = "high",
    status: str | None = "new",
    started: datetime | None = None,
    rule: str = "r1",
    **values: Any,
) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    start = started or now
    async with _factory(client)() as s:
        columns: dict[str, Any] = {
            "first_seen_baseline_at": start if status is not None else None,
            "last_seen_baseline_at": start if status is not None else None,
            "first_detected_at": start if status is not None else None,
            "sla_started_at": start if status is not None else None,
            "resolved_at": now if status == "fixed" else None,
            **values,
        }
        row = SecurityFinding(
            project_id=project_id,
            check_type=check_type,
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="semgrep",
            rule_id=rule,
            location_uri="src/a.py",
            fingerprint_basis="resource",
            severity=severity,
            first_seen_at=start,
            last_seen_at=now,
            status=status,
            **columns,
        )
        s.add(row)
        await s.commit()
        return row.id


async def _row(client: AsyncClient, finding_id: uuid.UUID) -> SecurityFinding:
    async with _factory(client)() as s:
        row: SecurityFinding = (
            await s.execute(sa.select(SecurityFinding).where(SecurityFinding.id == finding_id))
        ).scalar_one()
        return row


async def _set(client: AsyncClient, model: Any, row_id: Any, **values: Any) -> None:
    async with _factory(client)() as s:
        await s.execute(sa.update(model).where(model.id == uuid.UUID(str(row_id))).values(**values))
        await s.commit()


def _refresh() -> dict[str, Any]:
    from tasks.security_finding_sla import security_finding_sla_refresh_task

    summary: dict[str, Any] = security_finding_sla_refresh_task()
    assert summary["failed"] == 0 and summary["busy"] == 0, summary
    return summary


def _sweep() -> dict[str, Any]:
    from tasks.security_finding_sla import security_finding_sla_sweep_task

    summary: dict[str, Any] = security_finding_sla_sweep_task()
    assert "skipped_reason" not in summary, summary
    return summary


async def _listed(
    client: AsyncClient, scene: Scene, who: User, **params: Any
) -> dict[str, dict[str, Any]]:
    response = await client.get(
        f"/v1/projects/{scene.project_id}/findings",
        params={"limit": 100, **params},
        headers=_auth(who),
    )
    assert response.status_code == 200, response.text
    return {item["id"]: item for item in response.json()["items"]}


def _to(sink: list[dict[str, Any]], project_id: uuid.UUID) -> list[dict[str, Any]]:
    return [
        n
        for n in sink
        if n.get("in_app_message_key") == "security_finding_sla_breach"
        and n["in_app_target_id"] == str(project_id)
    ]


# ---------------------------------------------------------------------------
# The SQL deadline equals the Python one (hardening rule 2)
# ---------------------------------------------------------------------------


async def test_the_sql_deadline_is_the_python_deadline(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = await _scene(client)
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_IAC_LOW", "3")
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SECRET_DETECTION_CRITICAL", "2")
    monkeypatch.setenv("VULN_SLA_DAYS_MEDIUM", "45")
    # Starts on both sides of a UTC midnight, and earlier pauses.
    base = datetime.combine(_today() - timedelta(days=5), time(0), tzinfo=UTC)
    starts = [base - timedelta(minutes=1), base, base + timedelta(hours=23, minutes=59)]
    made: list[uuid.UUID] = []
    for check in CHECK_TYPE_VALUES:
        for severity in ("critical", "high", "medium", "low", "info", "unknown"):
            for n, start in enumerate(starts):
                made.append(
                    await _finding(
                        client,
                        scene.project_id,
                        check_type=check,
                        severity=severity,
                        started=start,
                        sla_paused_days=n * 2,
                    )
                )
    # A start that only the first detection gives.
    fallback = await _finding(client, scene.project_id, started=base, sla_started_at=None)
    made.append(fallback)

    with sync_session_scope() as session:
        for check in CHECK_TYPE_VALUES:
            sla.refresh_pair(session, scene.project_id, check, today=_today())
        session.commit()
    checked = 0
    for finding_id in made:
        row = await _row(client, finding_id)
        expected = security_finding_due_on(
            sla_started_at=row.sla_started_at or row.first_detected_at,
            days=security_finding_sla_days(row.check_type, row.severity),
            paused_days=row.sla_paused_days,
        )
        assert row.due_on == expected, (row.check_type, row.severity, row.sla_started_at)
        checked += expected is not None
    # Every gate with every windowed severity got one, and the overrides applied.
    assert checked == len(CHECK_TYPE_VALUES) * 4 * len(starts) + 1
    iac_low = [
        r
        for r in [await _row(client, f) for f in made]
        if (r.check_type, r.severity) == ("iac", "low")
    ]
    spans = set()
    for r in iac_low:
        assert r.due_on is not None and r.sla_started_at is not None
        spans.add((r.due_on - r.sla_started_at.astimezone(UTC).date()).days - r.sla_paused_days)
    assert spans == {3}


# ---------------------------------------------------------------------------
# Lifecycle (hardening rule 5)
# ---------------------------------------------------------------------------


async def test_the_lifecycle_new_due_paused_expired_overdue_fixed(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]]
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SAST_HIGH", "10")
    scene = await _scene(client)
    started = _noon(_today() - timedelta(days=4))
    finding_id = await _finding(client, scene.project_id, started=started)

    # New: the hourly pass fills the deadline, six days from now.
    assert _refresh()["findings_changed"] >= 1
    row = await _row(client, finding_id)
    assert row.due_on == started.date() + timedelta(days=10) == _today() + timedelta(days=6)
    listed = await _listed(client, scene, scene.viewer)
    item = listed[str(finding_id)]
    assert (item["due_on"], item["overdue"], item["sla_paused"]) == (
        row.due_on.isoformat(),
        False,
        False,
    )
    assert str(finding_id) in await _listed(
        client, scene, scene.viewer, sla="due_soon", due_within_days=6
    )
    assert str(finding_id) not in await _listed(
        client, scene, scene.viewer, sla="due_soon", due_within_days=5
    )
    assert str(finding_id) not in await _listed(client, scene, scene.viewer, sla="none")

    # An exception is approved: the clock stops at once, no task needed.
    opened = await client.post(
        f"/v1/projects/{scene.project_id}/finding-exceptions",
        headers=_auth(scene.developer),
        json={
            "justification": JUSTIFICATION,
            "decision_kind": "accept",
            "expires_on": (_today() + timedelta(days=30)).isoformat(),
            "scope_kind": "finding",
            "security_finding_id": str(finding_id),
            "pauses_sla": True,
        },
    )
    assert opened.status_code == 201, opened.text
    exception_id = opened.json()["id"]
    decided = await client.post(
        f"{APPROVALS}/{opened.json()['approval_id']}/decision",
        headers=_auth(scene.admin),
        json={"approve": True, "note": None},
    )
    assert decided.status_code == 200, decided.text
    row = await _row(client, finding_id)
    assert (row.due_on, row.sla_paused_on, row.sla_paused_days) == (None, _today(), 0)
    item = (await _listed(client, scene, scene.viewer))[str(finding_id)]
    assert (item["due_on"], item["overdue"], item["sla_paused"]) == (None, False, True)
    assert set(await _listed(client, scene, scene.viewer, sla="paused")) == {str(finding_id)}
    assert str(finding_id) not in await _listed(client, scene, scene.viewer, sla="none")
    # A pass while paused changes nothing.
    assert _refresh()["findings_changed"] == 0

    # Twenty days later the exception's last day has passed: the expiry sweep
    # ends it and the finding gets those twenty days back.
    await _set(client, SecurityFinding, finding_id, sla_paused_on=_today() - timedelta(days=20))
    await _set(
        client,
        FindingException,
        exception_id,
        expires_on=_today() - timedelta(days=1),
        requested_at=datetime.now(tz=UTC) - timedelta(days=2),
    )
    from tasks.security_finding_exception_expiry import security_finding_exception_expiry_task

    assert security_finding_exception_expiry_task.run()["expired"] >= 1
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.sla_paused_days) == (None, 20)
    assert row.due_on == started.date() + timedelta(days=30)
    item = (await _listed(client, scene, scene.viewer))[str(finding_id)]
    assert (item["sla_paused"], item["sla_paused_days"], item["overdue"]) == (False, 20, False)

    # Time passes until the last day was yesterday: overdue, and the sweep
    # reports the crossing (today 00:00 UTC) to everyone who can see it.
    await _set(
        client,
        SecurityFinding,
        finding_id,
        sla_started_at=_noon(_today() - timedelta(days=31)),
    )
    _refresh()
    row = await _row(client, finding_id)
    assert row.due_on == _today() - timedelta(days=1)
    assert set(await _listed(client, scene, scene.viewer, sla="overdue")) == {str(finding_id)}
    assert (await _listed(client, scene, scene.viewer))[str(finding_id)]["overdue"] is True
    detail = await client.get(
        f"/v1/projects/{scene.project_id}/findings/{finding_id}", headers=_auth(scene.viewer)
    )
    assert (detail.json()["overdue"], detail.json()["due_on"]) == (
        True,
        (_today() - timedelta(days=1)).isoformat(),
    )
    summary = _sweep()
    assert summary["detail_code"] == "security_finding_sla_sweep.complete"
    alerts = _to(sent, scene.project_id)
    assert {a["user_id"] for a in alerts} == {
        str(u.id)
        for u in (scene.admin, scene.admin2, scene.developer, scene.viewer, scene.parent_viewer)
    }
    first = alerts[0]
    assert first["kind"] == "security_check" and first["channels"] == []
    assert first["in_app_params"]["count"] == 1
    assert first["in_app_link"] == f"/projects/{scene.project_id}?tab=devsecops&view=findings"

    # Fixed by a person: no longer overdue, and the sweep is silent. Under
    # analysis it is still open work, so still overdue.
    analyzing = await client.patch(
        f"/v1/projects/{scene.project_id}/findings/{finding_id}/status",
        headers=_auth(scene.developer),
        json={"status": "analyzing"},
    )
    assert analyzing.status_code == 200, analyzing.text
    assert set(await _listed(client, scene, scene.viewer, sla="overdue")) == {str(finding_id)}
    fixed = await client.patch(
        f"/v1/projects/{scene.project_id}/findings/{finding_id}/status",
        headers=_auth(scene.developer),
        json={"status": "fixed", "justification": "Removed the shell call."},
    )
    assert fixed.status_code == 200, fixed.text
    assert str(finding_id) not in await _listed(client, scene, scene.viewer, sla="overdue")
    assert (await _listed(client, scene, scene.viewer))[str(finding_id)]["overdue"] is False
    sent.clear()
    _sweep()
    assert _to(sent, scene.project_id) == []


async def test_a_revoked_pause_gives_back_the_days_it_took(client: AsyncClient) -> None:
    scene = await _scene(client)
    started = _noon(_today() - timedelta(days=2))
    finding_id = await _finding(client, scene.project_id, started=started)
    async with _factory(client)() as s:
        exception = FindingException(
            scope_kind="finding",
            project_id=scene.project_id,
            check_type="sast",
            security_finding_id=finding_id,
            justification=JUSTIFICATION,
            decision_kind="accept",
            requested_by_user_id=scene.developer.id,
            approver_user_id=scene.admin.id,
            status="approved",
            approved_at=datetime.now(tz=UTC),
            pauses_sla=True,
            expires_on=_today() + timedelta(days=9),
        )
        s.add(exception)
        await s.commit()
        exception_id = exception.id
    await _set(client, SecurityFinding, finding_id, active_exception_id=exception_id)
    _refresh()
    assert (await _row(client, finding_id)).sla_paused_on == _today()
    await _set(client, SecurityFinding, finding_id, sla_paused_on=_today() - timedelta(days=4))

    revoked = await client.post(
        f"/v1/projects/{scene.project_id}/finding-exceptions/{exception_id}/revoke",
        headers=_auth(scene.admin),
        json={"reason": "the input validation was removed"},
    )
    assert revoked.status_code == 200, revoked.text
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.sla_paused_days) == (None, 4)
    assert row.due_on == started.date() + timedelta(days=30 + 4)


async def test_an_exception_that_does_not_pause_leaves_the_clock(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding_id = await _finding(
        client, scene.project_id, started=_noon(_today() - timedelta(days=40))
    )
    async with _factory(client)() as s:
        exception = FindingException(
            scope_kind="finding",
            project_id=scene.project_id,
            check_type="sast",
            security_finding_id=finding_id,
            justification=JUSTIFICATION,
            decision_kind="accept",
            requested_by_user_id=scene.developer.id,
            approver_user_id=scene.admin.id,
            status="approved",
            approved_at=datetime.now(tz=UTC),
            pauses_sla=False,
            expires_on=_today() + timedelta(days=9),
        )
        s.add(exception)
        await s.commit()
        exception_id = exception.id
    await _set(client, SecurityFinding, finding_id, active_exception_id=exception_id)
    _refresh()
    row = await _row(client, finding_id)
    assert row.sla_paused_on is None and row.due_on is not None
    item = (await _listed(client, scene, scene.viewer))[str(finding_id)]
    assert (item["effective_status"], item["sla_paused"], item["overdue"]) == (
        "suppressed",
        False,
        True,
    )
    # The filters read the same: overdue, not paused.
    assert str(finding_id) in await _listed(client, scene, scene.viewer, sla="overdue")
    assert str(finding_id) not in await _listed(client, scene, scene.viewer, sla="paused")


async def test_the_refresh_is_idempotent_and_follows_the_environment(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = await _scene(client)
    finding_id = await _finding(client, scene.project_id, started=_noon(_today()))
    first = _refresh()
    assert first["findings_changed"] >= 1
    assert _refresh()["findings_changed"] == 0
    assert (await _row(client, finding_id)).due_on == _today() + timedelta(days=30)
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SAST_HIGH", "5")
    assert _refresh()["findings_changed"] >= 1
    assert (await _row(client, finding_id)).due_on == _today() + timedelta(days=5)


# ---------------------------------------------------------------------------
# What gets no deadline and no alert
# ---------------------------------------------------------------------------


async def test_what_gets_no_deadline(client: AsyncClient) -> None:
    scene = await _scene(client)
    start = _noon(_today() - timedelta(days=3))
    info = await _finding(client, scene.project_id, severity="info", started=start)
    # Outside the workflow even with a start on the row.
    outside = await _finding(
        client,
        scene.project_id,
        status=None,
        started=start,
        sla_started_at=start,
        first_detected_at=start,
    )
    secondary = await _finding(client, scene.project_id, check_type="sca", started=start)
    archived = await _finding(client, scene.archived_id, started=start)
    async with _factory(client)() as s:
        s.add(
            ProjectSecurityCheckSetting(
                project_id=scene.project_id,
                check_type="sca",
                not_applicable=False,
                baseline_source="self_scan",
                baseline_source_origin="pinned",
                baseline_source_reason="the portal scans this project",
                baseline_source_changed_at=datetime.now(tz=UTC),
            )
        )
        await s.commit()
    _refresh()
    for finding_id in (info, outside, secondary, archived):
        assert (await _row(client, finding_id)).due_on is None, finding_id
    nothing = await _listed(client, scene, scene.viewer, sla="none", include_secondary="true")
    assert {str(info), str(outside), str(secondary)} <= set(nothing)


async def test_the_sweep_reports_only_open_unpaused_baseline_crossings(
    client: AsyncClient, sent: list[dict[str, Any]]
) -> None:
    scene = await _scene(client)
    yesterday = _today() - timedelta(days=1)

    async def crossed(project_id: uuid.UUID, **values: Any) -> uuid.UUID:
        return await _finding(
            client, project_id, started=_noon(yesterday - timedelta(days=30)), **values
        )

    reported = await crossed(scene.project_id)
    await crossed(scene.project_id, status="false_positive")
    await crossed(scene.project_id, check_type="sca")
    # Crossed long ago: outside the window, on the list only.
    await _finding(client, scene.project_id, started=_noon(_today() - timedelta(days=60)))
    # The deadline is today: it has not crossed yet.
    await _finding(client, scene.project_id, started=_noon(_today() - timedelta(days=30)))
    # An archived project's finding, its deadline set before the archive.
    archived = await crossed(scene.archived_id)
    await _set(client, SecurityFinding, archived, due_on=yesterday)
    async with _factory(client)() as s:
        s.add(
            ProjectSecurityCheckSetting(
                project_id=scene.project_id,
                check_type="sca",
                not_applicable=False,
                baseline_source="self_scan",
                baseline_source_origin="pinned",
                baseline_source_reason="the portal scans this project",
                baseline_source_changed_at=datetime.now(tz=UTC),
            )
        )
        await s.commit()

    summary = _sweep()
    assert (await _row(client, reported)).due_on == yesterday
    alerts = _to(sent, scene.project_id)
    assert {a["in_app_params"]["count"] for a in alerts} == {1}
    assert str(scene.outsider.id) not in {a["user_id"] for a in alerts}
    assert str(scene.inactive.id) not in {a["user_id"] for a in alerts}
    assert str(scene.robot.id) not in {a["user_id"] for a in alerts}
    assert _to(sent, scene.archived_id) == []
    assert summary["findings_crossed"] >= 1
    assert summary["window_end"] is not None


async def test_the_sweep_starts_where_the_last_succeeded_run_ended(
    client: AsyncClient, sent: list[dict[str, Any]]
) -> None:
    from tasks.security_finding_sla import DETAIL_CODE, SWEEP_TASK_NAME

    scene = await _scene(client)
    # Crossed three days ago: only a window that reaches back covers it.
    finding_id = await _finding(
        client, scene.project_id, started=_noon(_today() - timedelta(days=34))
    )
    _sweep()
    assert _to(sent, scene.project_id) == []
    anchor = datetime.now(tz=UTC) - timedelta(days=4)
    async with _factory(client)() as s:
        s.add(
            TaskRun(
                task_name=SWEEP_TASK_NAME,
                started_at=datetime.now(tz=UTC) + timedelta(seconds=5),
                finished_at=datetime.now(tz=UTC) + timedelta(seconds=6),
                outcome="succeeded",
                result={
                    "detail_code": DETAIL_CODE,
                    "detail_params": {"window_end": anchor.isoformat()},
                },
            )
        )
        # A run that ended any other way is never an anchor, however recent.
        for outcome in TASK_RUN_OUTCOME_VALUES:
            if outcome == "succeeded":
                continue
            s.add(
                TaskRun(
                    task_name=SWEEP_TASK_NAME,
                    started_at=datetime.now(tz=UTC) + timedelta(seconds=10),
                    finished_at=datetime.now(tz=UTC) + timedelta(seconds=11),
                    outcome=outcome,
                    result={
                        "detail_code": DETAIL_CODE,
                        "detail_params": {"window_end": datetime.now(tz=UTC).isoformat()},
                    },
                )
            )
        await s.commit()
    try:
        summary = _sweep()
        assert summary["window_start"] == anchor.isoformat()
        assert (await _row(client, finding_id)).due_on == _today() - timedelta(days=4)
        assert len(_to(sent, scene.project_id)) == 5
    finally:
        # The anchor would widen every later sweep of this database.
        async with _factory(client)() as s:
            await s.execute(sa.delete(TaskRun).where(TaskRun.task_name == SWEEP_TASK_NAME))
            await s.commit()


# ---------------------------------------------------------------------------
# Each layer on its own (hardening rule 8): the refresh nulls a paused or
# secondary finding's deadline before any read, which hides the read and
# sweep conditions behind it. These rows carry a deadline the refresh has
# not cleared yet.
# ---------------------------------------------------------------------------


async def _approved_exception(
    client: AsyncClient,
    scene: Scene,
    finding_id: uuid.UUID,
    *,
    expires_on: date,
    scope: str = "finding",
) -> uuid.UUID:
    """``scope="other"``: a project rule over the finding's rule, so a second
    one can stand next to a finding exception."""
    scoped: dict[str, Any] = (
        {"scope_kind": "finding", "security_finding_id": finding_id}
        if scope == "finding"
        else {"scope_kind": "project_rule", "rule_id": "r1"}
    )
    # Asked the day before its last day at the latest (the table's CHECK).
    asked = _noon(min(expires_on, _today() - timedelta(days=4)) - timedelta(days=1))
    async with _factory(client)() as s:
        exception = FindingException(
            project_id=scene.project_id,
            check_type="sast",
            **scoped,
            justification=JUSTIFICATION,
            decision_kind="accept",
            requested_by_user_id=scene.developer.id,
            approver_user_id=scene.admin.id,
            requested_at=asked,
            status="approved",
            approved_at=asked + timedelta(hours=1),
            pauses_sla=True,
            expires_on=expires_on,
        )
        s.add(exception)
        await s.commit()
        exception_id = exception.id
    await _set(client, SecurityFinding, finding_id, active_exception_id=exception_id)
    return exception_id


async def test_a_pause_reads_as_paused_before_the_refresh_clears_the_deadline(
    client: AsyncClient,
) -> None:
    scene = await _scene(client)
    yesterday = _today() - timedelta(days=1)
    finding_id = await _finding(client, scene.project_id, due_on=yesterday)
    await _approved_exception(client, scene, finding_id, expires_on=_today() + timedelta(days=3))
    item = (await _listed(client, scene, scene.viewer))[str(finding_id)]
    assert (item["due_on"], item["sla_paused"], item["overdue"]) == (
        yesterday.isoformat(),
        True,
        False,
    )
    assert str(finding_id) not in await _listed(client, scene, scene.viewer, sla="overdue")
    assert str(finding_id) not in await _listed(
        client, scene, scene.viewer, sla="due_soon", due_within_days=30
    )
    assert str(finding_id) in await _listed(client, scene, scene.viewer, sla="paused")


async def test_the_last_day_itself_is_not_overdue(client: AsyncClient) -> None:
    scene = await _scene(client)
    today = await _finding(client, scene.project_id, due_on=_today())
    late = await _finding(client, scene.project_id, due_on=_today() - timedelta(days=1))
    listed = await _listed(client, scene, scene.viewer)
    assert (listed[str(today)]["overdue"], listed[str(late)]["overdue"]) == (False, True)
    assert set(await _listed(client, scene, scene.viewer, sla="overdue")) == {str(late)}
    soon = await _listed(client, scene, scene.viewer, sla="due_soon", due_within_days=1)
    assert set(soon) == {str(today)}


async def test_an_exception_past_its_last_day_no_longer_pauses_before_its_sweep(
    client: AsyncClient,
) -> None:
    """The expiry sweep has not run: the exception is still recorded, but its
    last day has passed, so the hourly refresh resumes the clock."""
    scene = await _scene(client)
    started = _noon(_today() - timedelta(days=2))
    finding_id = await _finding(
        client,
        scene.project_id,
        started=started,
        sla_paused_on=_today() - timedelta(days=3),
        sla_paused_until=_today() - timedelta(days=1),
    )
    await _approved_exception(client, scene, finding_id, expires_on=_today() - timedelta(days=1))
    _refresh()
    row = await _row(client, finding_id)
    assert row.active_exception_id is not None
    assert (row.sla_paused_on, row.sla_paused_days) == (None, 3)
    assert row.due_on == started.date() + timedelta(days=33)
    # The list does not read the expired exception as a pause either.
    assert str(finding_id) not in await _listed(client, scene, scene.viewer, sla="paused")
    assert str(finding_id) in await _listed(
        client, scene, scene.viewer, sla="due_soon", due_within_days=40
    )


async def test_the_sweep_conditions_each_leave_out_their_finding(client: AsyncClient) -> None:
    from tasks.security_finding_sla import crossed_counts

    scene = await _scene(client)
    yesterday = _today() - timedelta(days=1)
    reported = await _finding(client, scene.project_id, due_on=yesterday)
    closed = await _finding(client, scene.project_id, status="not_affected", due_on=yesterday)
    secondary = await _finding(client, scene.project_id, check_type="sca", due_on=yesterday)
    paused = await _finding(client, scene.project_id, due_on=yesterday)
    await _approved_exception(client, scene, paused, expires_on=_today() + timedelta(days=3))
    await _finding(client, scene.archived_id, due_on=yesterday)
    async with _factory(client)() as s:
        s.add(
            ProjectSecurityCheckSetting(
                project_id=scene.project_id,
                check_type="sca",
                not_applicable=False,
                baseline_source="self_scan",
                baseline_source_origin="pinned",
                baseline_source_reason="the portal scans this project",
                baseline_source_changed_at=datetime.now(tz=UTC),
            )
        )
        await s.commit()
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        counts = {
            project_id: count
            for project_id, _name, _group, count in crossed_counts(
                session, start=now - timedelta(hours=24), now=now, today=_today()
            )
        }
    assert counts.get(scene.project_id) == 1, (reported, closed, secondary, paused)
    assert scene.archived_id not in counts


@pytest.mark.parametrize(
    "params",
    [{"sla": "late"}, {"sla": "due_soon", "due_within_days": 366}, {"due_within_days": 0}],
)
async def test_the_documented_422s(client: AsyncClient, params: dict[str, Any]) -> None:
    """docs-uat ``security-findings-sla-422`` and ``-due-within-422``: the
    query is checked before the project or the setting."""
    scene = await _scene(client)
    response = await client.get(
        f"/v1/projects/{uuid.UUID(int=0)}/findings", params=params, headers=_auth(scene.admin)
    )
    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith("application/problem+json")


# ---------------------------------------------------------------------------
# Security review follow-ups
# ---------------------------------------------------------------------------


async def _paused(
    client: AsyncClient, scene: Scene, *, since_days: int, last_day_ago: int
) -> tuple[uuid.UUID, datetime]:
    """A finding paused ``since_days`` ago by an exception whose last day was
    ``last_day_ago`` days ago, and nothing has run since that day."""
    started = _noon(_today() - timedelta(days=2))
    finding_id = await _finding(
        client,
        scene.project_id,
        started=started,
        sla_paused_on=_today() - timedelta(days=since_days),
        sla_paused_until=_today() - timedelta(days=last_day_ago),
    )
    await _approved_exception(
        client, scene, finding_id, expires_on=_today() - timedelta(days=last_day_ago)
    )
    return finding_id, started


async def test_a_late_refresh_adds_only_the_days_the_exception_stood(
    client: AsyncClient,
) -> None:
    """S1: paused ten days ago by an exception whose last day was six days
    ago; the refresh first runs today. Days 10..6 ago are five paused days,
    not ten."""
    from structlog.testing import capture_logs

    scene = await _scene(client)
    finding_id, started = await _paused(client, scene, since_days=10, last_day_ago=6)
    with capture_logs() as logs:
        _refresh()
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.sla_paused_until, row.sla_paused_days) == (None, None, 5)
    assert row.due_on == started.date() + timedelta(days=30 + 5)
    # S4: one event for the days added, none for an unchanged row.
    ended = [e for e in logs if e["event"] == "security_finding.sla_pause_ended"]
    mine = [e for e in ended if e["finding_id"] == str(finding_id)]
    assert [(e["days_added"], e["cause"]) for e in mine] == [(5, "sla_refresh")]
    with capture_logs() as again:
        _refresh()
    assert not [
        e
        for e in again
        if e["event"] == "security_finding.sla_pause_ended" and e["finding_id"] == str(finding_id)
    ]


async def test_turning_the_setting_on_after_the_expiry_adds_only_real_days(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = await _scene(client)
    finding_id, started = await _paused(client, scene, since_days=12, last_day_ago=9)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    from tasks.security_finding_sla import security_finding_sla_refresh_task

    assert security_finding_sla_refresh_task() == {"enabled": False, "skipped_reason": "disabled"}
    assert (await _row(client, finding_id)).sla_paused_days == 0
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _refresh()
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.sla_paused_days) == (None, 4)
    assert row.due_on == started.date() + timedelta(days=34)


async def test_an_archived_project_restored_later_adds_no_archived_days(
    client: AsyncClient,
) -> None:
    from datetime import UTC as _UTC

    from models import Project
    from services.finding_exception_service import refresh_restored_project

    scene = await _scene(client)
    finding_id, started = await _paused(client, scene, since_days=20, last_day_ago=15)
    await _set(client, Project, scene.project_id, archived_at=datetime.now(tz=_UTC))
    _refresh()
    assert (await _row(client, finding_id)).sla_paused_on is not None  # no writes
    await _set(client, Project, scene.project_id, archived_at=None)
    async with _factory(client)() as s:
        await refresh_restored_project(s, scene.project_id, actor_id=None)
        await s.commit()
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.sla_paused_days) == (None, 6)
    assert row.due_on == started.date() + timedelta(days=36)


async def test_a_new_pause_after_a_run_out_one_starts_today(client: AsyncClient) -> None:
    scene = await _scene(client)
    finding_id, _started = await _paused(client, scene, since_days=10, last_day_ago=6)
    other = await _approved_exception(
        client, scene, finding_id, expires_on=_today() + timedelta(days=5), scope="other"
    )
    await _set(client, SecurityFinding, finding_id, active_exception_id=other)
    _refresh()
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.sla_paused_until, row.sla_paused_days) == (
        _today(),
        _today() + timedelta(days=5),
        5,
    )
    assert row.due_on is None


async def test_the_deadline_does_not_depend_on_the_session_time_zone(
    client: AsyncClient,
) -> None:
    """N8a: the refresh in a session set to Asia/Seoul (UTC+9) writes the
    UTC day, as the Python twin computes it."""
    scene = await _scene(client)
    base = datetime.combine(_today() - timedelta(days=3), time(0), tzinfo=UTC)
    made = [
        await _finding(client, scene.project_id, started=start)
        for start in (base - timedelta(minutes=1), base, base + timedelta(hours=15, minutes=30))
    ]
    with sync_session_scope() as session:
        # LOCAL: the connection goes back to the pool and on to other tests.
        session.execute(sa.text("SET LOCAL TIME ZONE 'Asia/Seoul'"))
        sla.refresh_pair(session, scene.project_id, "sast", today=_today())
        assert session.scalar(sa.text("SHOW TIME ZONE")) == "Asia/Seoul"
        session.commit()
    for finding_id in made:
        row = await _row(client, finding_id)
        assert row.sla_started_at is not None
        assert row.due_on == security_finding_due_on(
            sla_started_at=row.sla_started_at, days=30
        ), row.sla_started_at


async def test_sweep_recipients_follow_the_group_cascade(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]]
) -> None:
    """N8b: a member of the parent group is told while the cascade is on, and
    someone with memberships at both levels is told once."""
    scene = await _scene(client)
    async with _factory(client)() as s:
        both = await make_user(s)
        group = await s.get(Team, scene.group_id)
        assert group is not None and group.path
        parent = await s.get(Team, group.path[-1])
        await make_membership(s, user=both, team=parent, role="group_admin")
        await make_membership(s, user=both, team=group, role="viewer")
        await s.commit()
    await _finding(client, scene.project_id, started=_noon(_today() - timedelta(days=31)))
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    _sweep()
    told = [a["user_id"] for a in _to(sent, scene.project_id)]
    assert told.count(str(both.id)) == 1
    assert str(scene.parent_viewer.id) in told
    sent.clear()
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    _sweep()
    told = [a["user_id"] for a in _to(sent, scene.project_id)]
    assert str(scene.parent_viewer.id) not in told
    assert str(both.id) in told  # through the direct membership


async def test_a_busy_or_failed_refresh_keeps_the_sweep_window_open(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]]
) -> None:
    """S3 and N8c: a check another connection holds is ``busy``, an injected
    error ``failed``, the other checks are still refreshed, and the sweep
    then records no anchor."""
    import services.finding_exception_expiry as expiry
    from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL, _judgment_lock_params
    from tasks.security_finding_sla import run_sweep

    scene = await _scene(client)
    held = await _finding(client, scene.project_id, started=_noon(_today()))
    broken = await _finding(client, scene.project_id, check_type="iac", started=_noon(_today()))
    fine = await _finding(client, scene.project_id, check_type="dast", started=_noon(_today()))
    monkeypatch.setattr(expiry, "WORKER_LOCK_TIMEOUT_SECONDS", 1)
    real = sla.refresh_pair

    def flaky(session: Any, project_id: uuid.UUID, check_type: str, **kwargs: Any) -> Any:
        if (project_id, check_type) == (scene.project_id, "iac"):
            raise RuntimeError("injected")
        return real(session, project_id, check_type, **kwargs)

    monkeypatch.setattr(sla, "refresh_pair", flaky)
    with sync_session_scope() as holder:
        holder.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(scene.project_id, "sast"))
        summary = sla.refresh_all(today=_today())
        assert summary.busy >= 1 and summary.failed >= 1, summary
        swept = run_sweep()
        holder.rollback()
    assert "detail_code" not in swept and swept["refresh"]["busy"] >= 1
    assert (await _row(client, held)).due_on is None
    assert (await _row(client, broken)).due_on is None
    assert (await _row(client, fine)).due_on == _today() + timedelta(days=30)
    from tasks.security_finding_sla import security_finding_sla_refresh_task

    with pytest.raises(RuntimeError):
        security_finding_sla_refresh_task()


async def test_a_notification_that_could_not_be_queued_keeps_the_window_open(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tasks.notify
    from tasks.security_finding_sla import run_sweep

    scene = await _scene(client)
    await _finding(client, scene.project_id, started=_noon(_today() - timedelta(days=31)))

    def broker_down(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", broker_down)
    summary = run_sweep()
    assert summary["notifications_failed"] >= 1
    assert "detail_code" not in summary


async def test_an_exception_does_not_pause_unless_asked(client: AsyncClient) -> None:
    """N5: ``pauses_sla`` is false unless the request says otherwise."""
    scene = await _scene(client)
    finding_id = await _finding(client, scene.project_id, started=_noon(_today()))
    opened = await client.post(
        f"/v1/projects/{scene.project_id}/finding-exceptions",
        headers=_auth(scene.developer),
        json={
            "justification": JUSTIFICATION,
            "decision_kind": "accept",
            "expires_on": (_today() + timedelta(days=30)).isoformat(),
            "scope_kind": "finding",
            "security_finding_id": str(finding_id),
        },
    )
    assert opened.status_code == 201, opened.text
    assert opened.json()["pauses_sla"] is False
    decided = await client.post(
        f"{APPROVALS}/{opened.json()['approval_id']}/decision",
        headers=_auth(scene.admin),
        json={"approve": True, "note": None},
    )
    assert decided.status_code == 200, decided.text
    row = await _row(client, finding_id)
    assert (row.sla_paused_on, row.due_on) == (None, _today() + timedelta(days=30))


async def test_nothing_in_an_archived_project_is_overdue(client: AsyncClient) -> None:
    """N7: the archived project's list reads no finding as overdue or due soon."""
    scene = await _scene(client)
    late = await _finding(client, scene.archived_id, due_on=_today() - timedelta(days=1))
    soon = await _finding(client, scene.archived_id, due_on=_today() + timedelta(days=1))
    response = await client.get(
        f"/v1/projects/{scene.archived_id}/findings", headers=_auth(scene.viewer)
    )
    assert response.status_code == 200, response.text
    items = {i["id"]: i for i in response.json()["items"]}
    assert (items[str(late)]["overdue"], items[str(late)]["due_on"]) == (
        False,
        (_today() - timedelta(days=1)).isoformat(),
    )
    for value in ("overdue", "due_soon"):
        filtered = await client.get(
            f"/v1/projects/{scene.archived_id}/findings",
            params={"sla": value, "due_within_days": 5},
            headers=_auth(scene.viewer),
        )
        assert filtered.status_code == 200, filtered.text
        assert filtered.json()["items"] == [], value
    assert str(soon) in items


# ---------------------------------------------------------------------------
# Stage 2b open set on package findings (unit 2b-01, D2b-5, plan 12 M2)
# ---------------------------------------------------------------------------


async def test_a_package_gates_suppressed_counts_as_open_only_while_unresolved(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Findings of a recorded grype upload (several CVEs per package): an
    unresolved ``suppressed`` is overdue like ``new``, as the SCA gate and its
    sweep always counted it; a ``suppressed`` with a resolution time (a closed
    finding that recurred, R10) and ``not_affected`` are not. The list filter,
    the list's ``overdue`` field and the sweep all agree."""
    from tasks.security_finding_sla import crossed_counts
    from tests._security_check_ingest import ingest_async, seed_upload
    from tests.unit.integrations.sarif import _fixtures as fx

    scene = await _scene(client)
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path))
    # Ingest only: the findings get no state from a judgment, the test sets it.
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    run_id = seed_upload(
        scene.project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca"
    )
    await ingest_async(run_id)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    async with _factory(client)() as s:
        ids = list(
            (
                await s.execute(
                    sa.select(SecurityFinding.id)
                    .where(
                        SecurityFinding.project_id == scene.project_id,
                        SecurityFinding.check_type == "sca",
                    )
                    .order_by(SecurityFinding.fingerprint)
                )
            ).scalars()
        )
    assert len(ids) >= 4, "the recorded upload carries several package findings"
    yesterday = _today() - timedelta(days=1)
    now = datetime.now(tz=UTC)
    states = {
        "suppressed_open": {"status": "suppressed", "resolved_at": None},
        "suppressed_resolved": {"status": "suppressed", "resolved_at": now - timedelta(days=3)},
        "not_affected": {"status": "not_affected", "resolved_at": None},
        "new": {"status": "new", "resolved_at": None},
    }
    named = dict(zip(states, ids, strict=False))
    for name, values in states.items():
        await _set(client, SecurityFinding, named[name], due_on=yesterday, **values)

    overdue = await _listed(client, scene, scene.viewer, sla="overdue")
    assert {named["suppressed_open"], named["new"]} == {
        uuid.UUID(i) for i in overdue if uuid.UUID(i) in named.values()
    }
    listed = await _listed(client, scene, scene.viewer)
    flags = {name: listed[str(named[name])]["overdue"] for name in states}
    assert flags == {
        "suppressed_open": True,
        "suppressed_resolved": False,
        "not_affected": False,
        "new": True,
    }
    with sync_session_scope() as session:
        counts = {
            project_id: count
            for project_id, _name, _group, count in crossed_counts(
                session, start=now - timedelta(hours=24), now=now, today=_today()
            )
        }
    assert counts.get(scene.project_id) == 2


# ---------------------------------------------------------------------------
# The refresh right after a first upload, before any statistics
# ---------------------------------------------------------------------------

#: Findings of the just-uploaded project. Large enough that a plan comparing
#: every row with every row reads millions, small enough to seed in seconds.
_NEW_ROWS = 2000
#: Another project's findings. With few of them the planner happens to reach
#: the rows by id; from about this size it reads the pair again for each row.
_OTHER_ROWS = 40000


def _bulk_findings(project_id: uuid.UUID, count: int) -> list[dict[str, Any]]:
    now = datetime.now(tz=UTC)
    return [
        {
            "project_id": project_id,
            "check_type": "sast",
            "fingerprint": uuid.uuid4().hex * 2,
            "fingerprint_version": 1,
            "tool_family": "semgrep",
            "rule_id": "r1",
            "location_uri": "src/a.py",
            "fingerprint_basis": "resource",
            "severity": "high",
            "status": "new",
            "first_seen_at": now,
            "last_seen_at": now,
            "first_seen_baseline_at": now,
            "last_seen_baseline_at": now,
            "first_detected_at": now,
            "sla_started_at": now,
        }
        for _ in range(count)
    ]


def _rows_read(node: dict[str, Any]) -> float:
    """The most rows any one node of the plan went through, over its loops.

    Reads of ``finding_exceptions`` do not count. Each finding looks its
    exception up by id, and with the few exceptions other tests leave behind
    the planner reads that small table whole instead of using its index.
    """
    if node.get("Relation Name") == "finding_exceptions":
        return 0.0
    own = (
        node.get("Actual Rows", 0)
        + node.get("Rows Removed by Join Filter", 0)
        + node.get("Rows Removed by Filter", 0)
    ) * node.get("Actual Loops", 1)
    below = [_rows_read(child) for child in node.get("Plans", [])]
    return float(max([own, *below]))


@pytest.mark.parametrize("history", ["false", "true"])
async def test_the_refresh_does_not_go_quadratic_without_statistics(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, history: str
) -> None:
    """An upload's rows are judged in the transaction that inserted them, so
    no ANALYZE can have seen them: the planner expects one row where there are
    thousands. The statements the refresh runs must stay linear anyway."""
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", history)
    scene = await _scene(client)
    other = await _scene(client)

    with sync_session_scope() as session:
        connection = session.connection()
        session.execute(sa.insert(SecurityFinding), _bulk_findings(other.project_id, _OTHER_ROWS))
        # Statistics that know the table and not the new project.
        session.execute(sa.text("ANALYZE security_findings"))
        session.execute(sa.insert(SecurityFinding), _bulk_findings(scene.project_id, _NEW_ROWS))

        plans: list[dict[str, Any]] = []
        kinds: list[str] = []

        def explain(conn: Any, cursor: Any, statement: str, parameters: Any, *_: Any) -> None:
            text = " ".join(statement.split())
            if not text.startswith(("WITH sla_refresh", "SELECT security_findings.id ")):
                return
            kinds.append(text.split()[0])
            probe = conn.connection.cursor()
            probe.execute("SAVEPOINT explain_refresh")
            probe.execute("EXPLAIN (ANALYZE, FORMAT JSON) " + statement, parameters)
            plans.append(probe.fetchone()[0][0]["Plan"])
            probe.execute("ROLLBACK TO SAVEPOINT explain_refresh")
            probe.close()

        sa.event.listen(connection, "before_cursor_execute", explain)
        try:
            changed = sla.refresh_pair(session, scene.project_id, "sast", today=_today())
        finally:
            sa.event.remove(connection, "before_cursor_execute", explain)
        due = session.execute(
            sa.select(sa.func.count(), sa.func.count(SecurityFinding.due_on)).where(
                SecurityFinding.project_id == scene.project_id
            )
        ).one()
        session.rollback()

    assert len(changed) == _NEW_ROWS
    assert tuple(due) == (_NEW_ROWS, _NEW_ROWS)
    # The update, and with the history on the look for deadlines about to move,
    # which must not work out the whole pair a second time.
    assert kinds == (["SELECT", "WITH"] if history == "true" else ["WITH"])
    for plan in plans:
        # A few passes over the whole table are fine. The join that compared
        # every new finding with every other goes through millions.
        assert _rows_read(plan) <= 4 * (_NEW_ROWS + _OTHER_ROWS), plan
