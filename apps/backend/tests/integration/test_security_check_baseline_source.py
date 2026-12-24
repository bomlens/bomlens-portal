# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Baseline source of the SCA and container checks (unit 2a-13) on real Postgres.

Every request goes through the real routes, every run through the real ingest
path (``run_ingest``) with the recorded grype output of
``tests/fixtures/sarif`` (hardening rules 3 and 6), and every assertion reads
committed rows through a session that did not write them.

The lifecycle test walks the plan's sequence (rule 5): the portal scans the
project, so SARIF uploads are secondary (A); a Team Admin pins SARIF (B);
then the portal's own scan again (A); then SARIF again (B). Each step checks
the states, where the SLA starts, and the audit rows.

Once judging starts the source in effect is recorded, and only a Team Admin
moves it: the later-scan, SBOM and deletion tests hold that (security review).
Notifications are recorded, not queued, by the ``notified`` fixture.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import Table, delete, func, select, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from api.v1.security_check_projects import router as projects_router
from api.v1.security_findings import router as findings_router
from core.db import sync_session_scope
from models import (
    AuditLog,
    Project,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckRun,
    SecurityFinding,
    User,
)
from services.security_check_baseline_source import (
    AUDIT_REASON_FINDING,
    AUDIT_REASON_SWITCHED,
    MESSAGE_KEY_RECORDED_SELF_SCAN,
    MESSAGE_KEY_TO_SELF_SCAN,
    MESSAGE_KEY_TO_UPLOAD,
)
from services.security_check_ingest_service import ADVISORY_LOCK_CLASS
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests._security_check_ingest import findings_of, get_run
from tests._security_check_upload import build_app, jwt_for
from tests.integration.test_security_finding_ingest import (
    drop_results,
    read,
    upload,
    variant,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

USER_AGENT = "baseline-source-test/1.0"
LOG4SHELL = "CVE-2021-44228-log4j-core"
REQUESTS = "CVE-2024-47081-requests"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    return tmp_path


@pytest.fixture(autouse=True)
def _no_rate_counters_left() -> Iterator[None]:
    """Every PUT counts against the limiter in Redis. The suite resets it
    before each test; this also clears what the last test leaves."""
    from core.ratelimit import limiter

    yield
    limiter.reset()


@pytest.fixture(autouse=True)
def notified(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """In-app notifications the changes queued, instead of queueing them."""
    from tasks.notify import send_notification_task

    sent: list[dict[str, Any]] = []

    def record(*args: Any, **kwargs: Any) -> None:
        sent.append({"args": args, **kwargs})

    monkeypatch.setattr(send_notification_task, "delay", record)
    return sent


class World:
    def __init__(self, project: Project, people: dict[str, User]) -> None:
        self.project = project
        self.people = people


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> World:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        elsewhere = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        people: dict[str, User] = {}
        for name, where, role in (
            ("viewer", team, "viewer"),
            ("developer", team, "developer"),
            ("group_admin", team, "group_admin"),
            ("outsider", elsewhere, "group_admin"),
        ):
            user = await make_user(session)
            await make_membership(session, user=user, team=where, role=role)
            people[name] = user
        people["super_admin"] = await make_user(session, is_superuser=True)
    return World(project, people)


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from slowapi.errors import RateLimitExceeded

    from core.ratelimit import rate_limit_exceeded_handler

    app = build_app()
    # As main.py installs it: RFC 7807 with Retry-After.
    app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)  # type: ignore[arg-type]
    app.include_router(projects_router)
    app.include_router(findings_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as instance:
        yield instance
    engine = getattr(app.state, "engine", None)
    if engine is not None:
        await engine.dispose()


def url(project_id: uuid.UUID, gate: str = "sca") -> str:
    return f"/v1/projects/{project_id}/security-checks/{gate}/baseline-source"


async def put(
    client: AsyncClient,
    who: User,
    project_id: uuid.UUID,
    source: str | None,
    *,
    gate: str = "sca",
    reason: str = "the team triages in CI",
) -> Response:
    return await client.put(
        url(project_id, gate),
        json={"baseline_source": source, "reason": reason},
        headers={"authorization": f"Bearer {jwt_for(who)}", "user-agent": USER_AGENT},
    )


async def get(client: AsyncClient, who: User, path: str, params: Any = None) -> Response:
    return await client.get(
        path, params=params, headers={"authorization": f"Bearer {jwt_for(who)}"}
    )


async def portal_scanned(
    db_factory: async_sessionmaker[Any], project: Project, kind: str = "source"
) -> None:
    async with db_factory() as session:
        await make_scan(session, project=project, kind=kind, status="succeeded")


def self_scan_recorded(project_id: uuid.UUID, gate: str = "sca") -> None:
    """A record of the portal's own scan of the gate, as the scan pipeline writes."""
    with sync_session_scope() as session:
        session.add(
            SecurityCheckRun(
                project_id=project_id,
                check_type=gate,
                source="self_scan",
                processing_status="completed",
                baseline_eligible=False,
                baseline_ineligible_reasons=["self_scan"],
            )
        )
        session.commit()


def portal_history_deleted(project_id: uuid.UUID) -> None:
    """Every scan and self-scan record of the project, gone (deletion or retention)."""
    with sync_session_scope() as session:
        session.execute(delete(Scan).where(Scan.project_id == project_id))
        session.execute(
            delete(SecurityCheckRun).where(
                SecurityCheckRun.project_id == project_id, SecurityCheckRun.source == "self_scan"
            )
        )
        session.commit()


def statuses(project_id: uuid.UUID) -> set[str | None]:
    return {f.status for f in findings_of(project_id)}


def by_rule(project_id: uuid.UUID) -> dict[str, SecurityFinding]:
    return {f.rule_id: f for f in findings_of(project_id)}


def setting(project_id: uuid.UUID, gate: str = "sca") -> ProjectSecurityCheckSetting | None:
    with sync_session_scope() as session:
        row = session.get(ProjectSecurityCheckSetting, (project_id, gate))
        if row is not None:
            session.expunge(row)
        return row


def audits(project_id: uuid.UUID, *, reason: str) -> list[AuditLog]:
    """Explicit audit rows of the project's team with ``reason``."""
    with sync_session_scope() as session:
        team_id = session.execute(
            select(Project.team_id).where(Project.id == project_id)
        ).scalar_one()
        rows = list(
            session.execute(
                select(AuditLog)
                .where(
                    AuditLog.group_id == team_id,
                    AuditLog.diff["reason"].astext == reason,
                )
                .order_by(AuditLog.created_at, AuditLog.id)
            ).scalars()
        )
        session.expunge_all()
    return rows


def listener_rows(project_id: uuid.UUID) -> list[AuditLog]:
    """Rows the audit listener wrote for the settings table."""
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(AuditLog)
                .where(
                    AuditLog.target_table == "project_security_check_settings",
                    AuditLog.target_id.like(f"%{project_id}%"),
                    AuditLog.diff["reason"].astext.is_(None),
                )
                .order_by(AuditLog.created_at, AuditLog.id)
            ).scalars()
        )
        session.expunge_all()
    return rows


def diff(row: AuditLog) -> dict[str, Any]:
    assert row.diff is not None
    return row.diff


def without(*rules: str) -> bytes:
    return variant(fx.GRYPE_CVE, drop_results(lambda r: r["ruleId"] not in rules))


def moment(value: str) -> datetime:
    return datetime.fromisoformat(value)


# ---------------------------------------------------------------------------
# Who may read and change it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("who", "read_status", "write_status"),
    [
        ("viewer", 200, 403),
        ("developer", 200, 403),
        ("group_admin", 200, 200),
        ("super_admin", 200, 200),
        ("outsider", 404, 404),
    ],
)
async def test_who_may_read_and_change_the_setting(
    client: AsyncClient, world: World, who: str, read_status: int, write_status: int
) -> None:
    person = world.people[who]
    read_response = await get(client, person, url(world.project.id))
    assert read_response.status_code == read_status, read_response.text
    response = await put(client, person, world.project.id, "sarif_upload")
    assert response.status_code == write_status, response.text
    stored = setting(world.project.id)
    if write_status == 200:
        assert stored is not None and stored.baseline_source == "sarif_upload"
        assert stored.baseline_source_changed_by_user_id == person.id
    else:
        assert stored is None
        assert response.headers["content-type"].startswith("application/problem+json")


@pytest.mark.parametrize("gate", ["secret_detection", "sast", "iac", "dast"])
async def test_a_check_with_one_source_has_no_setting(
    client: AsyncClient, world: World, gate: str
) -> None:
    admin = world.people["group_admin"]
    response = await put(client, admin, world.project.id, "sarif_upload", gate=gate)
    assert response.status_code == 422
    assert response.json()["type"].endswith("security-check-baseline-source-not-applicable")
    assert (await get(client, admin, url(world.project.id, gate))).status_code == 422
    assert setting(world.project.id, gate) is None


@pytest.mark.parametrize(
    "body",
    [
        {"baseline_source": "portal", "reason": "x"},
        {"baseline_source": "self_scan", "reason": "   "},
        {"baseline_source": "self_scan"},
        {"reason": "x"},
        {"baseline_source": "self_scan", "reason": "x", "extra": 1},
    ],
)
async def test_the_body_is_validated(client: AsyncClient, world: World, body: Any) -> None:
    response = await client.put(
        url(world.project.id),
        json=body,
        headers={"authorization": f"Bearer {jwt_for(world.people['group_admin'])}"},
    )
    assert response.status_code == 422
    assert setting(world.project.id) is None


async def test_the_read_follows_the_automatic_rule(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    viewer = world.people["viewer"]
    before = (await get(client, viewer, url(world.project.id))).json()
    assert (before["baseline_source"], before["automatic_source"], before["configured_source"]) == (
        "sarif_upload",
        "sarif_upload",
        None,
    )
    assert before["self_scan_history"] is False
    await portal_scanned(db_factory, world.project)
    after = (await get(client, viewer, url(world.project.id))).json()
    assert (after["baseline_source"], after["self_scan_history"]) == ("self_scan", True)
    # A source scan is not a container scan.
    container = (await get(client, viewer, url(world.project.id, "container"))).json()
    assert (container["baseline_source"], container["self_scan_history"]) == (
        "sarif_upload",
        False,
    )


async def test_the_same_source_with_another_reason_replaces_the_reason(
    client: AsyncClient, world: World, notified: list[dict[str, Any]]
) -> None:
    """Security review decision 6: the reason is updated (the listener audits
    it) and answered; the source in effect does not move. The same reason
    again changes nothing."""
    admin = world.people["group_admin"]
    first = await put(client, admin, world.project.id, "sarif_upload", reason="first")
    assert first.status_code == 200
    again = await put(client, admin, world.project.id, "sarif_upload", reason="second")
    assert again.status_code == 200
    body = again.json()
    assert (body["switched_at"], body["findings_rederived"], body["reason"]) == (
        None,
        False,
        "second",
    )
    row = setting(world.project.id)
    assert row is not None
    assert (row.baseline_source, row.baseline_source_origin, row.baseline_source_reason) == (
        "sarif_upload",
        "pinned",
        "second",
    )
    changed_at = row.baseline_source_changed_at
    rows = listener_rows(world.project.id)
    assert len(rows) == 2
    assert "baseline_source_reason" in diff(rows[-1])
    third = await put(client, admin, world.project.id, "sarif_upload", reason="second")
    assert third.status_code == 200 and third.json()["reason"] == "second"
    row = setting(world.project.id)
    assert row is not None and row.baseline_source_changed_at == changed_at
    assert len(listener_rows(world.project.id)) == 2
    assert audits(world.project.id, reason=AUDIT_REASON_SWITCHED) == []
    assert notified == []


async def test_the_portal_scan_needs_a_scan_to_be_the_baseline(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Security review decision 2: without any portal scan of the check its
    own scan cannot be the baseline (the gate would show nothing)."""
    project, admin = world.project, world.people["group_admin"]
    response = await put(client, admin, project.id, "self_scan")
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    problem = response.json()
    assert problem["type"].endswith("security-check-baseline-source-no-self-scan")
    assert problem["check_type"] == "sca"
    assert setting(project.id) is None
    # A container scan is not an SCA scan.
    await portal_scanned(db_factory, project, kind="container")
    assert (await put(client, admin, project.id, "self_scan")).status_code == 422
    assert (await put(client, admin, project.id, "self_scan", gate="container")).status_code == 200
    # A record of the portal's own scan counts as well as a succeeded scan.
    self_scan_recorded(project.id)
    assert (await put(client, admin, project.id, "self_scan")).status_code == 200


async def test_pinning_the_source_already_in_effect_is_not_a_switch(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The setting changes (audited by the listener), the source in effect
    does not: no switch time, nothing re-derived, no switch audit row."""
    project = world.project
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    response = await put(client, world.people["group_admin"], project.id, "self_scan")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["configured_source"], body["switched_at"], body["findings_rederived"]) == (
        "self_scan",
        None,
        False,
    )
    # Recorded by the upload as judging started, now pinned.
    assert (body["origin"], setting(project.id).baseline_source_origin) == (  # type: ignore[union-attr]
        "pinned",
        "pinned",
    )
    assert audits(project.id, reason=AUDIT_REASON_SWITCHED) == []
    assert len(listener_rows(project.id)) == 1
    assert {f.status for f in findings_of(project.id)} == {None}


async def test_a_row_made_for_the_source_keeps_the_declaration_empty(
    client: AsyncClient, world: World
) -> None:
    """``reason`` belongs to the applicability declaration (0107)."""
    admin = world.people["group_admin"]
    assert (
        await put(client, admin, world.project.id, "sarif_upload", gate="container")
    ).status_code == 200
    row = setting(world.project.id, "container")
    assert row is not None
    assert (row.not_applicable, row.reason, row.baseline_source_reason) == (
        False,
        None,
        "the team triages in CI",
    )
    # Declaring the container check not applicable later keeps the source.
    response = await client.put(
        f"/v1/projects/{world.project.id}/security-checks/container/settings",
        json={"not_applicable": True, "reason": "no images"},
        headers={"authorization": f"Bearer {jwt_for(admin)}"},
    )
    assert response.status_code == 200, response.text
    row = setting(world.project.id, "container")
    assert row is not None
    assert (row.not_applicable, row.reason, row.baseline_source) == (
        True,
        "no images",
        "sarif_upload",
    )


# ---------------------------------------------------------------------------
# The lifecycle: A -> B -> A -> B
# ---------------------------------------------------------------------------


async def test_switching_back_and_forth(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    notified: list[dict[str, Any]],
) -> None:
    project, admin = world.project, world.people["group_admin"]
    await portal_scanned(db_factory, project)

    # A, automatic: the uploads are secondary and get no state (R14).
    first = await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    received = get_run(first).received_at
    rows = by_rule(project.id)
    assert len(rows) == 13 and {f.status for f in rows.values()} == {None}
    # Judging started with the portal's scan recorded: the admins are told.
    assert [(n["user_id"], n["in_app_message_key"]) for n in notified] == [
        (str(admin.id), MESSAGE_KEY_RECORDED_SELF_SCAN)
    ]
    notified.clear()

    # B: SARIF pinned. Every finding a unit shows opens, its SLA from the switch.
    response = await put(client, admin, project.id, "sarif_upload")
    assert response.status_code == 200, response.text
    body = response.json()
    switched = moment(body["switched_at"])
    assert switched > received
    assert (body["baseline_source"], body["configured_source"], body["automatic_source"]) == (
        "sarif_upload",
        "sarif_upload",
        "self_scan",
    )
    assert (body["findings_rederived"], body["findings_opened"], body["findings_changed"]) == (
        True,
        13,
        0,
    )
    rows = by_rule(project.id)
    assert {
        (f.status, f.first_detected_at, f.sla_started_at, f.source_switched_at)
        for f in rows.values()
    } == {("new", received, switched, switched)}
    finding_rows = audits(project.id, reason=AUDIT_REASON_FINDING)
    assert len(finding_rows) == 13
    assert {(a.actor_user_id, diff(a)["transition"], diff(a)["status"]) for a in finding_rows} == {
        (admin.id, "source_switch", "new")
    }
    [switch_row] = audits(project.id, reason=AUDIT_REASON_SWITCHED)
    assert switch_row.actor_user_id == admin.id
    assert switch_row.diff is not None
    assert {k: switch_row.diff[k] for k in ("previous_baseline_source", "baseline_source")} == {
        "previous_baseline_source": "self_scan",
        "baseline_source": "sarif_upload",
    }
    assert (switch_row.diff["findings_opened"], switch_row.diff["findings_changed"]) == (13, 0)
    [listener] = listener_rows(project.id)
    # Decision 4: the explicit rows name the request as the listener's do.
    assert listener.user_agent == USER_AGENT and listener.ip is not None
    assert {(a.request_id, a.ip, a.user_agent) for a in [switch_row, *finding_rows]} == {
        (listener.request_id, listener.ip, listener.user_agent)
    }
    # Decision 8: the team admins are told, once each.
    assert [(n["user_id"], n["in_app_message_key"]) for n in notified] == [
        (str(admin.id), MESSAGE_KEY_TO_UPLOAD)
    ]
    assert notified[0]["in_app_params"] == {"project_name": project.name, "check_type": "sca"}
    assert notified[0]["in_app_link"] == f"/projects/{project.id}?tab=devsecops"

    # Live judgment now writes states: two findings leave and are fixed.
    gone = await asyncio.to_thread(
        upload, project.id, without(LOG4SHELL, REQUESTS), gate="sca", hours=1
    )
    gone_at = get_run(gone).received_at
    rows = by_rule(project.id)
    assert {(rows[r].status, rows[r].resolved_at) for r in (LOG4SHELL, REQUESTS)} == {
        ("fixed", gone_at)
    }

    # A again: nothing is rewritten, and runs stop writing states.
    response = await put(client, admin, project.id, "self_scan", reason="back to the portal")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["findings_rederived"], body["findings_opened"], body["findings_changed"]) == (
        True,
        0,
        0,
    )
    before = {
        r: (f.status, f.resolved_at, f.sla_started_at) for r, f in by_rule(project.id).items()
    }
    assert len(audits(project.id, reason=AUDIT_REASON_SWITCHED)) == 2
    assert len(audits(project.id, reason=AUDIT_REASON_FINDING)) == 13
    assert notified[-1]["in_app_message_key"] == MESSAGE_KEY_TO_SELF_SCAN
    # Log4Shell comes back and a third finding leaves: no state moves (R14).
    third = "CVE-2024-21272-mysql-connector-python"
    later = await asyncio.to_thread(
        upload, project.id, without(REQUESTS, third), gate="sca", hours=2
    )
    later_at = get_run(later).received_at
    assert {
        r: (f.status, f.resolved_at, f.sla_started_at) for r, f in by_rule(project.id).items()
    } == before

    # B again: the kept states catch up with what the runs saw meanwhile.
    response = await put(client, admin, project.id, "sarif_upload", reason="SARIF again")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["findings_rederived"], body["findings_opened"], body["findings_changed"]) == (
        True,
        0,
        2,
    )
    rows = by_rule(project.id)
    log4shell, mysql = rows[LOG4SHELL], rows[third]
    assert (log4shell.status, log4shell.reopened_count, log4shell.resolved_at) == ("new", 1, None)
    # The SLA start of a finding with a state is kept, not restarted.
    assert log4shell.sla_started_at == switched
    assert (mysql.status, mysql.resolved_at, mysql.resolution_context) == (
        "fixed",
        later_at,
        "general",
    )
    assert rows[REQUESTS].status == "fixed" and rows[REQUESTS].resolved_at == gone_at
    # The first switch's mark stays where it was.
    assert {f.source_switched_at for f in rows.values()} == {switched}
    finding_rows = audits(project.id, reason=AUDIT_REASON_FINDING)
    assert len(finding_rows) == 15
    assert sorted(diff(a)["transition"] for a in finding_rows[13:]) == ["fixed", "reopen"]
    assert len(audits(project.id, reason=AUDIT_REASON_SWITCHED)) == 3
    assert len(listener_rows(project.id)) == 3
    assert len(notified) == 3


async def test_the_automatic_rule_again_is_a_switch_too(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Null goes back to the automatic rule, which is the portal here."""
    project, admin = world.project, world.people["group_admin"]
    await portal_scanned(db_factory, project)
    assert (await put(client, admin, project.id, "sarif_upload")).json()["switched_at"]
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert {f.status for f in findings_of(project.id)} == {"new"}
    body = (await put(client, admin, project.id, None, reason="the rule again")).json()
    assert (body["baseline_source"], body["configured_source"], body["origin"]) == (
        "self_scan",
        None,
        "automatic",
    )
    assert body["switched_at"] is not None
    # The check is judged, so the rule's answer is recorded and stays.
    row = setting(project.id)
    assert row is not None
    assert (
        row.baseline_source,
        row.baseline_source_origin,
        row.baseline_source_reason,
        row.baseline_source_changed_by_user_id,
    ) == ("self_scan", "automatic", "the rule again", admin.id)
    portal_history_deleted(project.id)
    await asyncio.to_thread(upload, project.id, without(LOG4SHELL), gate="sca", hours=1)
    assert by_rule(project.id)[LOG4SHELL].status == "new"
    assert (await get(client, admin, url(project.id))).json()["baseline_source"] == "self_scan"


async def test_before_judging_the_automatic_rule_decides_on_every_read(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Null on a check not judged yet records nothing: the rule stays live."""
    project, admin = world.project, world.people["group_admin"]
    assert (await put(client, admin, project.id, "sarif_upload")).status_code == 200
    body = (await put(client, admin, project.id, None, reason="back to the rule")).json()
    assert (body["baseline_source"], body["origin"], body["reason"]) == (
        "sarif_upload",
        None,
        "back to the rule",
    )
    row = setting(project.id)
    assert row is not None
    assert (row.baseline_source, row.baseline_source_origin) == (None, None)
    await portal_scanned(db_factory, project)
    after = (await get(client, admin, url(project.id))).json()
    assert (after["baseline_source"], after["origin"]) == ("self_scan", None)
    # Judging starts: the rule's answer is recorded, and the reason and person
    # of the earlier change no longer describe the row.
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert statuses(project.id) == {None}
    row = setting(project.id)
    assert row is not None
    assert (
        row.baseline_source,
        row.baseline_source_origin,
        row.baseline_source_reason,
        row.baseline_source_changed_by_user_id,
    ) == ("self_scan", "automatic", None, None)
    # The admin guide: the cleared reason stays in the audit log.
    assert any("back to the rule" in str(diff(r)) for r in listener_rows(project.id))


# ---------------------------------------------------------------------------
# Live ingestion and the first calculation read the setting
# ---------------------------------------------------------------------------


async def test_a_pinned_portal_source_makes_uploads_secondary(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Pinned before any upload: the first upload starts judging and keeps
    the pinned source rather than recording the rule's."""
    project = world.project
    await portal_scanned(db_factory, project, kind="sbom")
    body = (await put(client, world.people["group_admin"], project.id, "self_scan")).json()
    # Nothing to re-derive: the check has no findings yet and no flag.
    assert (body["switched_at"], body["findings_rederived"]) == (None, False)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert statuses(project.id) == {None}
    row = setting(project.id)
    assert row is not None
    assert (row.baseline_source, row.baseline_source_origin) == ("self_scan", "pinned")
    [started] = audits(project.id, reason="security_finding_judgment_started")
    assert diff(started)["baseline_source_recorded"] is None


async def test_a_pinned_sarif_source_is_judged_despite_a_portal_scan(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    project = world.project
    await portal_scanned(db_factory, project)
    await put(client, world.people["group_admin"], project.id, "sarif_upload")
    run = await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    received = get_run(run).received_at
    assert {
        (f.status, f.sla_started_at, f.source_switched_at) for f in findings_of(project.id)
    } == {("new", received, None)}


async def test_a_check_waiting_for_its_first_calculation_is_left_to_it(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services.security_finding_initial_calc import calculate_pair

    project = world.project
    await portal_scanned(db_factory, project)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")

    body = (await put(client, world.people["group_admin"], project.id, "sarif_upload")).json()
    assert (body["switched_at"] is not None, body["findings_rederived"]) == (True, False)
    assert {f.status for f in findings_of(project.id)} == {None}

    def calculate() -> None:
        with sync_session_scope() as session:
            calculate_pair(session, project.id, "sca")
            session.commit()

    await asyncio.to_thread(calculate)
    # Judged as the baseline: the pinned SARIF source, not the portal's scan.
    assert {f.status for f in findings_of(project.id)} == {"new"}
    row = setting(project.id)
    assert row is not None
    assert (row.baseline_source, row.baseline_source_origin) == ("sarif_upload", "pinned")


async def test_with_the_flag_off_only_the_setting_changes(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = world.project
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    response = await put(client, world.people["group_admin"], project.id, "sarif_upload")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["baseline_source"], body["findings_rederived"], body["findings_opened"]) == (
        "sarif_upload",
        False,
        0,
    )
    assert {f.status for f in findings_of(project.id)} == {None}
    assert audits(project.id, reason=AUDIT_REASON_FINDING) == []
    [row] = audits(project.id, reason=AUDIT_REASON_SWITCHED)
    assert row.diff is not None and row.diff["findings_rederived"] is False
    # The findings API stays hidden.
    listing = await get(client, world.people["viewer"], f"/v1/projects/{project.id}/findings")
    assert listing.status_code == 404


# ---------------------------------------------------------------------------
# The findings list folds the secondary source
# ---------------------------------------------------------------------------


async def test_the_list_follows_the_switch(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    project, viewer = world.project, world.people["viewer"]
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    listing = f"/v1/projects/{project.id}/findings"

    folded = (await get(client, viewer, listing)).json()
    assert folded["items"] == []
    assert folded["baseline_sources"][0]["secondary_total"] == 13
    shown = (await get(client, viewer, listing, {"include_secondary": "true"})).json()
    assert len(shown["items"]) == 13
    assert {i["secondary_source"] for i in shown["items"]} == {True}

    await put(client, world.people["group_admin"], project.id, "sarif_upload")
    after = (await get(client, viewer, listing)).json()
    assert len(after["items"]) == 13
    assert {(i["secondary_source"], i["status"]) for i in after["items"]} == {(False, "new")}
    assert after["baseline_sources"][0] == {
        "check_type": "sca",
        "baseline_source": "sarif_upload",
        "configured_source": "sarif_upload",
        "secondary_total": 0,
    }
    one = after["items"][0]
    detail = (await get(client, viewer, f"{listing}/{one['id']}")).json()
    assert detail["gate_baseline_source"] == "sarif_upload"
    assert detail["source_switched_at"] == one["source_switched_at"] is not None


# ---------------------------------------------------------------------------
# The judgment lock
# ---------------------------------------------------------------------------


async def test_a_switch_waits_for_the_judgment_lock(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5: an upload being judged holds the gate; the change answers 503."""
    monkeypatch.setattr(
        "services.security_check_baseline_source.security_finding_api_lock_timeout_seconds",
        lambda: 1,
    )
    project = world.project
    held = threading.Event()
    release = threading.Event()

    def hold_lock() -> None:
        with sync_session_scope() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
                {"c": ADVISORY_LOCK_CLASS, "k": f"{project.id}:sca"},
            )
            held.set()
            release.wait(timeout=30)
            session.rollback()

    thread = threading.Thread(target=hold_lock)
    thread.start()
    try:
        assert held.wait(timeout=10)
        response = await put(client, world.people["group_admin"], project.id, "sarif_upload")
    finally:
        release.set()
        thread.join(timeout=30)
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert response.json()["type"].endswith("security-check-busy")
    assert setting(project.id) is None
    # Another gate's lock is another key.
    assert (
        await put(client, world.people["group_admin"], project.id, "sarif_upload", gate="container")
    ).status_code == 200


# ---------------------------------------------------------------------------
# Once judging starts, only a Team Admin moves the source (decision 1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record", ["source_scan", "sbom_ingest", "self_scan_record"])
async def test_a_portal_scan_after_judging_started_leaves_the_uploads_the_baseline(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    notified: list[dict[str, Any]],
    record: str,
) -> None:
    """Someone who can only scan or upload an SBOM cannot make the SARIF
    gate secondary once it is judged."""
    project, viewer = world.project, world.people["viewer"]
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert statuses(project.id) == {"new"}
    row = setting(project.id)
    assert row is not None
    assert (
        row.baseline_source,
        row.baseline_source_origin,
        row.baseline_source_reason,
        row.baseline_source_changed_by_user_id,
        row.not_applicable,
        row.reason,
    ) == ("sarif_upload", "automatic", None, None, False, None)
    [started] = audits(project.id, reason="security_finding_judgment_started")
    assert diff(started)["baseline_source_recorded"] == "sarif_upload"

    if record == "source_scan":
        await portal_scanned(db_factory, project)
    elif record == "sbom_ingest":
        await portal_scanned(db_factory, project, kind="sbom")
    else:
        self_scan_recorded(project.id)

    body = (await get(client, viewer, url(project.id))).json()
    assert (
        body["baseline_source"],
        body["automatic_source"],
        body["origin"],
        body["configured_source"],
    ) == ("sarif_upload", "self_scan", "automatic", None)
    run = await asyncio.to_thread(upload, project.id, without(LOG4SHELL), gate="sca", hours=1)
    assert by_rule(project.id)[LOG4SHELL].status == "fixed"
    assert by_rule(project.id)[LOG4SHELL].resolved_at == get_run(run).received_at
    listing = (await get(client, viewer, f"/v1/projects/{project.id}/findings")).json()
    assert listing["baseline_sources"][0]["secondary_total"] == 0
    assert len(listing["items"]) == 13
    assert notified == []


async def test_deleting_the_portal_scans_keeps_the_portal_the_baseline(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    project = world.project
    await portal_scanned(db_factory, project)
    self_scan_recorded(project.id)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert statuses(project.id) == {None}
    portal_history_deleted(project.id)
    body = (await get(client, world.people["viewer"], url(project.id))).json()
    assert (
        body["baseline_source"],
        body["automatic_source"],
        body["self_scan_history"],
        body["origin"],
    ) == ("self_scan", "sarif_upload", False, "automatic")
    await asyncio.to_thread(upload, project.id, without(LOG4SHELL), gate="sca", hours=1)
    assert statuses(project.id) == {None}


async def test_the_first_calculation_records_the_source_too(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services.security_finding_initial_calc import AUDIT_REASON_COMPLETED, calculate_pair

    project, viewer = world.project, world.people["viewer"]
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    assert setting(project.id) is None
    # Not judged yet: the rule follows the portal's scans either way.
    await portal_scanned(db_factory, project)
    assert (await get(client, viewer, url(project.id))).json()["baseline_source"] == "self_scan"
    portal_history_deleted(project.id)
    assert (await get(client, viewer, url(project.id))).json()["baseline_source"] == "sarif_upload"
    await portal_scanned(db_factory, project)

    def calculate() -> None:
        with sync_session_scope() as session:
            calculate_pair(session, project.id, "sca")
            session.commit()

    await asyncio.to_thread(calculate)
    assert statuses(project.id) == {None}
    [completed] = audits(project.id, reason=AUDIT_REASON_COMPLETED)
    assert diff(completed)["baseline_source_recorded"] == "self_scan"
    portal_history_deleted(project.id)
    body = (await get(client, viewer, url(project.id))).json()
    assert (body["baseline_source"], body["origin"]) == ("self_scan", "automatic")


async def test_a_portal_scan_during_the_first_calculation_does_not_split_the_source(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first calculation records the source before it plans: a portal
    scan that finishes while the plan is written leaves the gate judged as
    the baseline and recorded as SARIF, not judged as the baseline and
    recorded as the portal's scan."""
    import services.security_finding_initial_calc as initial_calc

    project = world.project
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    original = initial_calc._write_holds
    scanned: list[bool] = []

    def scan_finishes_meanwhile(*args: Any, **kwargs: Any) -> Any:
        with sync_session_scope() as other:
            other.add(
                Scan(
                    project_id=project.id,
                    kind="source",
                    status="succeeded",
                    progress_percent=100,
                    scan_metadata={},
                )
            )
            other.commit()
        scanned.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(initial_calc, "_write_holds", scan_finishes_meanwhile)

    def calculate() -> None:
        with sync_session_scope() as session:
            initial_calc.calculate_pair(session, project.id, "sca")
            session.commit()

    await asyncio.to_thread(calculate)
    assert scanned == [True]
    assert statuses(project.id) == {"new"}
    row = setting(project.id)
    assert row is not None
    assert (row.baseline_source, row.baseline_source_origin) == ("sarif_upload", "automatic")
    [completed] = audits(project.id, reason=initial_calc.AUDIT_REASON_COMPLETED)
    assert (diff(completed)["baseline_source_recorded"], diff(completed)["secondary_source"]) == (
        "sarif_upload",
        False,
    )


def _freeze_against_a_first_declaration(project_id: uuid.UUID) -> list[str]:
    """A first not-applicable declaration of ``container`` (as
    ``security_check_settings_service.set_applicability`` writes it: the
    project row FOR UPDATE, then the insert) and the freeze of the same gate,
    on two connections. The declaration holds the row until the freeze waits,
    then inserts and commits. Returns what went wrong, if anything."""
    from services.security_check_baseline_source import freeze_automatic

    errors: list[str] = []
    freeze_pid: list[int] = []

    def freeze() -> None:
        try:
            with sync_session_scope() as session:
                session.execute(text("SET LOCAL lock_timeout = '15s'"))
                freeze_pid.append(session.execute(text("SELECT pg_backend_pid()")).scalar_one())
                freeze_automatic(session, project_id, "container")
                session.commit()
        except Exception as exc:  # noqa: BLE001 - reported to the test
            errors.append(f"freeze: {type(exc).__name__}: {exc}")

    with sync_session_scope() as declaring:
        declaring.execute(text("SET LOCAL lock_timeout = '15s'"))
        declaring.execute(
            select(Project.archived_at).where(Project.id == project_id).with_for_update()
        )
        thread = threading.Thread(target=freeze)
        thread.start()
        waiting = False
        with sync_session_scope() as probe:
            for _ in range(200):
                if freeze_pid:
                    waiting = bool(
                        probe.execute(
                            text(
                                "SELECT wait_event_type = 'Lock' FROM pg_stat_activity "
                                "WHERE pid = :pid"
                            ),
                            {"pid": freeze_pid[0]},
                        ).scalar()
                    )
                if waiting:
                    break
                probe.rollback()
                threading.Event().wait(0.05)
        if not waiting:
            errors.append("the freeze never waited for the declaration")
        try:
            declaring.add(
                ProjectSecurityCheckSetting(
                    project_id=project_id,
                    check_type="container",
                    not_applicable=True,
                    reason="no images in this repository",
                )
            )
            declaring.commit()
        except Exception as exc:  # noqa: BLE001 - reported to the test
            errors.append(f"declaration: {type(exc).__name__}: {exc}")
            declaring.rollback()
        thread.join(timeout=30)
    return errors


async def test_the_freeze_waits_for_a_first_declaration_without_a_deadlock(
    world: World,
) -> None:
    """Security re-review: the freeze takes the project row FOR KEY SHARE
    before it inserts, so it waits behind the declaration's FOR UPDATE with no
    tuple of its own yet, and then records the source on the declared row."""
    project = world.project
    errors = await asyncio.to_thread(_freeze_against_a_first_declaration, project.id)
    assert errors == []
    row = setting(project.id, "container")
    assert row is not None
    assert (row.not_applicable, row.reason, row.baseline_source, row.baseline_source_origin) == (
        True,
        "no images in this repository",
        "sarif_upload",
        "automatic",
    )


async def test_the_admins_are_told_when_judging_records_the_portal_scan(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    notified: list[dict[str, Any]],
) -> None:
    """Security re-review: the first upload of a check the portal scans
    makes the uploads secondary without anyone choosing it, so the group
    admins are told once, after the commit. Recording SARIF tells nobody."""
    from tasks.notify import send_notification_task

    project, admin = world.project, world.people["group_admin"]
    committed: list[bool] = []

    def record(*args: Any, **kwargs: Any) -> None:
        # Sent only once the run's transaction is visible to others.
        row = setting(project.id)
        committed.append(row is not None and row.baseline_source == "self_scan")
        notified.append({"args": args, **kwargs})

    monkeypatch.setattr(send_notification_task, "delay", record)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="container", hours=0)
    assert setting(project.id, "container").baseline_source == "sarif_upload"  # type: ignore[union-attr]
    assert notified == []
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    await asyncio.to_thread(upload, project.id, without(LOG4SHELL), gate="sca", hours=1)
    assert [
        (
            n["user_id"],
            n["in_app_message_key"],
            n["in_app_params"],
            n["in_app_target_id"],
            n["args"][2],
        )
        for n in notified
    ] == [
        (
            str(admin.id),
            MESSAGE_KEY_RECORDED_SELF_SCAN,
            {"project_name": project.name, "check_type": "sca"},
            str(project.id),
            [],
        )
    ]
    assert "secondary source" in notified[0]["in_app_title"]
    assert committed == [True]


async def test_the_first_calculation_tells_the_admins_after_it_commits(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    notified: list[dict[str, Any]],
) -> None:
    import services.security_finding_initial_calc as initial_calc

    project, admin = world.project, world.people["group_admin"]
    await portal_scanned(db_factory, project)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    assert notified == []
    committed: list[bool] = []

    def record(*_args: Any, **kwargs: Any) -> None:
        # Other projects' waiting pairs may be calculated in the same pass.
        if kwargs["in_app_target_id"] != str(project.id):
            return
        # Sent only once the pair's transaction is visible to others.
        row = setting(project.id)
        committed.append(row is not None and row.baseline_source == "self_scan")
        notified.append(kwargs)

    from tasks.notify import send_notification_task

    monkeypatch.setattr(send_notification_task, "delay", record)
    summary = await asyncio.to_thread(lambda: initial_calc.run_initial_calc(budget_seconds=60))
    assert summary.pairs_calculated >= 1
    assert committed == [True]
    assert [(n["user_id"], n["in_app_message_key"]) for n in notified] == [
        (str(admin.id), MESSAGE_KEY_RECORDED_SELF_SCAN)
    ]


async def test_a_failing_recorded_source_notice_leaves_the_upload(
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    notified: list[dict[str, Any]],
) -> None:
    """The notice is best effort: a failing admin lookup after the commit
    leaves the run completed and judged."""
    from sqlalchemy.exc import OperationalError

    import services.security_check_alerts as alerts

    def broken(*_args: Any, **_kwargs: Any) -> list[uuid.UUID]:
        raise OperationalError("SELECT groups.path", {}, Exception("connection lost"))

    monkeypatch.setattr(alerts, "admins_sync", broken)
    project = world.project
    await portal_scanned(db_factory, project)
    run_id = await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert get_run(run_id).processing_status == "completed"
    assert setting(project.id).baseline_source == "self_scan"  # type: ignore[union-attr]
    assert notified == []


async def test_only_package_checks_get_a_recorded_source(world: World) -> None:
    await asyncio.to_thread(upload, world.project.id, read(fx.CHECKOV), gate="iac", hours=0)
    assert setting(world.project.id, "iac") is None


# ---------------------------------------------------------------------------
# Notifications (decision 8)
# ---------------------------------------------------------------------------


async def test_the_group_admins_are_told_of_each_change_in_effect(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    notified: list[dict[str, Any]],
) -> None:
    project, admin = world.project, world.people["group_admin"]
    # Pinning the source already in effect, and a new reason: no change in effect.
    await put(client, admin, project.id, "sarif_upload")
    await put(client, admin, project.id, "sarif_upload", reason="another")
    assert notified == []
    await portal_scanned(db_factory, project)
    # The super admin changes it; the team admins are told, not the actor's role.
    response = await put(client, world.people["super_admin"], project.id, "self_scan")
    assert response.status_code == 200
    assert [
        (n["user_id"], n["in_app_message_key"], n["in_app_target_table"], n["in_app_target_id"])
        for n in notified
    ] == [(str(admin.id), MESSAGE_KEY_TO_SELF_SCAN, "projects", str(project.id))]
    assert notified[0]["args"][2] == []  # in-app only
    assert "portal's own scan" in notified[0]["in_app_title"]


async def test_a_notification_failure_leaves_the_change(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks.notify import send_notification_task

    def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(send_notification_task, "delay", broken)
    project = world.project
    await portal_scanned(db_factory, project)
    response = await put(client, world.people["group_admin"], project.id, "sarif_upload")
    assert response.status_code == 200, response.text
    assert response.json()["switched_at"] is not None
    row = setting(project.id)
    assert row is not None and row.baseline_source == "sarif_upload"


async def test_a_failing_admin_lookup_leaves_the_change(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    notified: list[dict[str, Any]],
) -> None:
    """Security re-review: the lookup of the team admins runs after the
    commit too, so a database error there is logged, not a 500."""
    from sqlalchemy.exc import OperationalError

    import services.security_check_alerts as alerts

    async def broken(*_args: Any, **_kwargs: Any) -> list[uuid.UUID]:
        raise OperationalError("SELECT groups.path", {}, Exception("connection lost"))

    monkeypatch.setattr(alerts, "_admins", broken)
    project = world.project
    await portal_scanned(db_factory, project)
    response = await put(client, world.people["group_admin"], project.id, "sarif_upload")
    assert response.status_code == 200, response.text
    assert response.json()["switched_at"] is not None
    row = setting(project.id)
    assert row is not None and row.baseline_source == "sarif_upload"
    assert notified == []


# ---------------------------------------------------------------------------
# Locks and rate (decision 3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("held", "expected"),
    [
        # What an insert referencing the project takes: FOR UPDATE would wait.
        ("key_share", 200),
        # Archiving, an UPDATE of the row, and a share lock both conflict.
        ("update", 503),
        ("share", 503),
    ],
)
async def test_the_project_row_is_held_for_no_key_update(
    client: AsyncClient,
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    held: str,
    expected: int,
) -> None:
    """Security review decision 3: the project row is locked FOR NO KEY
    UPDATE. Another transaction holds the row in each mode while the change
    runs; the change waits only where the modes conflict (503 once the
    lock timeout passes)."""
    monkeypatch.setattr(
        "services.security_check_baseline_source.security_finding_api_lock_timeout_seconds",
        lambda: 1,
    )
    project = world.project
    hold = threading.Event()
    release = threading.Event()

    def hold_project() -> None:
        with sync_session_scope() as session:
            if held == "update":
                session.execute(
                    update(Project).where(Project.id == project.id).values(name=Project.name)
                )
            else:
                session.execute(
                    select(Project.id)
                    .where(Project.id == project.id)
                    .with_for_update(read=True, key_share=held == "key_share")
                )
            hold.set()
            release.wait(timeout=30)
            session.rollback()

    thread = threading.Thread(target=hold_project)
    thread.start()
    try:
        assert hold.wait(timeout=10)
        response = await put(client, world.people["group_admin"], project.id, "sarif_upload")
    finally:
        release.set()
        thread.join(timeout=30)
    assert response.status_code == expected, response.text
    if expected == 503:
        assert response.json()["type"].endswith("security-check-busy")
        assert setting(project.id) is None


async def test_changes_are_rate_limited_per_person(
    client: AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "2/minute")
    admin, project = world.people["group_admin"], world.project
    assert (await put(client, admin, project.id, "sarif_upload", reason="one")).status_code == 200
    assert (await put(client, admin, project.id, "sarif_upload", reason="two")).status_code == 200
    # One budget per person, shared with the finding writes and approvals, not
    # one per project and check: the other check draws on it too.
    limited = await put(client, admin, project.id, "sarif_upload", reason="x", gate="container")
    assert limited.status_code == 429
    limited = await put(client, admin, project.id, "sarif_upload", reason="three")
    assert limited.status_code == 429
    assert limited.headers["content-type"].startswith("application/problem+json")
    assert int(limited.headers["retry-after"]) > 0
    assert setting(project.id).baseline_source_reason == "two"  # type: ignore[union-attr]
    # Another person has a budget of their own.
    other = await put(client, world.people["super_admin"], project.id, "sarif_upload", reason="x")
    assert other.status_code == 200


# ---------------------------------------------------------------------------
# The writer's guard on the async driver (decision 5)
# ---------------------------------------------------------------------------


def _fix_all(project_id: uuid.UUID) -> tuple[Any, dict[uuid.UUID, Any], list[Any]]:
    """The findings as read, and a transition to ``fixed`` for each."""
    from services import security_finding_judgment as judgment
    from services.security_finding_ingest import finding_row

    rows = {f.id: finding_row(f, secondary=False) for f in findings_of(project_id)}
    at = datetime.fromisoformat("2026-12-13T00:00:00+00:00")
    transitions = [
        judgment.FindingTransition(
            finding_id=row.id,
            kind=judgment.TRANSITION_FIXED,
            status="fixed",
            first_detected_at=row.first_detected_at,
            sla_started_at=row.sla_started_at,
            resolved_at=at,
            resolution_context="general",
            reopened_count=row.reopened_count,
        )
        for row in rows.values()
    ]
    return at, rows, transitions


async def _write_async(
    db_factory: async_sessionmaker[Any],
    project: Project,
    rows: dict[uuid.UUID, Any],
    transitions: list[Any],
) -> int:
    from sqlalchemy.orm import Session

    from services.security_finding_ingest import AuditBatch, write_finding_transitions

    async with db_factory() as session:
        assert session.get_bind().dialect.driver == "asyncpg"

        def write(sync: Session) -> int:
            return write_finding_transitions(
                sync,
                project.id,
                "sca",
                transitions,
                rows,
                AuditBatch(project.team_id),
                reason="test",
                context=lambda _item: {},
            )

        try:
            written = await session.run_sync(write)
        except BaseException:
            await session.rollback()
            raise
        await session.commit()
        return int(written)


async def test_the_async_writer_writes_each_chunk_in_one_statement(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.orm import Session

    import services.security_finding_ingest as writer

    project = world.project
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    at, rows, transitions = _fix_all(project.id)
    monkeypatch.setattr(writer, "BATCH_SIZE", 5)
    updates: list[Any] = []
    original = Session.execute

    def spy(self: Session, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        if getattr(statement, "table", None) is SecurityFinding.__table__:
            updates.append(params)
        return original(self, statement, params, **kwargs)

    monkeypatch.setattr(Session, "execute", spy)
    assert await _write_async(db_factory, project, rows, transitions) == 13
    # 13 rows in chunks of 5: three statements, none an executemany.
    assert updates == [None, None, None]
    assert {(f.status, f.resolved_at) for f in findings_of(project.id)} == {("fixed", at)}


async def test_the_async_writer_refuses_a_status_changed_under_it(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    project = world.project
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    _at, rows, transitions = _fix_all(project.id)
    # Another writer changes one finding between the read and the write.
    moved = transitions[0].finding_id
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding).where(SecurityFinding.id == moved).values(status="analyzing")
        )
        session.commit()
    with pytest.raises(RuntimeError, match=r"changed under the judgment lock \(12 of 13 written\)"):
        await _write_async(db_factory, project, rows, transitions)
    # Nothing of the chunk stays written.
    assert {f.status for f in findings_of(project.id) if f.id != moved} == {"new"}


async def test_the_async_writer_refuses_a_finding_written_twice(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Two transitions of one finding in a chunk write one row: the count
    tells, as it would for an executemany asyncpg cannot count (-1)."""
    project = world.project
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    _at, rows, transitions = _fix_all(project.id)
    with pytest.raises(RuntimeError, match=r"\(1 of 2 written\)"):
        await _write_async(db_factory, project, rows, [transitions[0], transitions[0]])
    assert statuses(project.id) == {"new"}


async def test_asyncpg_cannot_count_an_executemany(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Why the guard counts returned ids: a row count of a batched UPDATE on
    asyncpg is -1, so a guard on it would refuse everything or nothing."""
    from sqlalchemy import bindparam

    project = world.project
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    ids = [f.id for f in findings_of(project.id)][:2]
    table: Table = SecurityFinding.__table__  # type: ignore[assignment]
    async with db_factory() as session:
        result = await session.execute(
            update(table).where(table.c.id == bindparam("p_id")).values(updated_at=func.now()),
            [{"p_id": i} for i in ids],
        )
        await session.rollback()
    assert result.rowcount == -1


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


def test_live_constraints_list_the_vocabulary() -> None:
    from models.security_check_vocab import (
        BASELINE_SOURCE_CHECK_TYPES,
        BASELINE_SOURCE_ORIGIN_VALUES,
        BASELINE_SOURCE_VALUES,
    )

    with sync_session_scope() as session:
        rows: dict[str, str] = dict(
            session.execute(  # type: ignore[arg-type]
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conrelid = 'project_security_check_settings'::regclass"
                )
            ).all()
        )
    source = rows["ck_project_security_check_settings_baseline_source"]
    gate = rows["ck_project_security_check_settings_baseline_source_gate"]
    origin = rows["ck_project_security_check_settings_baseline_source_origin"]
    assert all(f"'{v}'" in origin for v in BASELINE_SOURCE_ORIGIN_VALUES), origin
    assert origin.count("'") == 2 * len(BASELINE_SOURCE_ORIGIN_VALUES), origin
    assert all(f"'{v}'" in source for v in BASELINE_SOURCE_VALUES), source
    assert source.count("'") == 2 * len(BASELINE_SOURCE_VALUES), source
    assert all(f"'{v}'" in gate for v in BASELINE_SOURCE_CHECK_TYPES), gate
    assert gate.count("'") == 2 * len(BASELINE_SOURCE_CHECK_TYPES), gate


#: A recorded automatic source, which every CHECK accepts.
AUTOMATIC: dict[str, Any] = {
    "baseline_source": "self_scan",
    "baseline_source_origin": "automatic",
    "baseline_source_changed_at": func.now(),
}


async def test_the_recorded_automatic_source_is_a_valid_row(world: World) -> None:
    """The base the refusals below change one column of."""
    from sqlalchemy import insert

    with sync_session_scope() as session:
        session.execute(
            insert(ProjectSecurityCheckSetting).values(
                project_id=world.project.id, check_type="sca", **AUTOMATIC
            )
        )
        session.rollback()


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"check_type": "sast", **AUTOMATIC}, "baseline_source_gate"),
        ({**AUTOMATIC, "baseline_source": "portal"}, "baseline_source"),
        ({**AUTOMATIC, "baseline_source_origin": "admin"}, "baseline_source_origin"),
        ({**AUTOMATIC, "baseline_source_origin": None}, "baseline_source_origin_set"),
        (
            {"baseline_source_origin": "automatic", "baseline_source_changed_at": func.now()},
            "baseline_source_origin_set",
        ),
        ({**AUTOMATIC, "baseline_source_origin": "pinned"}, "baseline_source_pinned"),
        ({**AUTOMATIC, "baseline_source_changed_at": None}, "baseline_source_changed"),
        (
            {"baseline_source_reason": " ", "baseline_source_changed_at": func.now()},
            "baseline_source_reason",
        ),
        ({"baseline_source_reason": "x"}, "baseline_source_changed"),
        ({"not_applicable": True, "check_type": "iac"}, "na_reason"),
    ],
)
async def test_the_table_refuses_what_the_service_never_writes(
    world: World, values: dict[str, Any], constraint: str
) -> None:
    from sqlalchemy import insert
    from sqlalchemy.exc import IntegrityError

    row: dict[str, Any] = {"project_id": world.project.id, "check_type": "sca", "reason": None}
    row.update(values)
    with sync_session_scope() as session:
        with pytest.raises(IntegrityError) as caught:
            session.execute(insert(ProjectSecurityCheckSetting).values(**row))
        session.rollback()
    assert f'"ck_project_security_check_settings_{constraint}"' in str(caught.value)


# ---------------------------------------------------------------------------
# The finding episode record across a switch (stage 5-01a, review decision B)
# ---------------------------------------------------------------------------


def _episodes_of(finding_id: uuid.UUID) -> list[Any]:
    from models.security_finding_episode import SecurityFindingEpisode as E

    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(E).where(E.finding_id == finding_id).order_by(E.episode_no)
            ).scalars()
        )
        session.expunge_all()
    return rows


async def test_a_switch_close_is_its_own_kind_and_its_reopening_carries_the_start(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A close a baseline source switch makes is ``closed_by_config``, which
    time to remediate leaves out; the switch reopening it is a reversal that
    carries the start on. The findings table is not changed for it."""
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "100/minute")
    project, admin = world.project, world.people["group_admin"]
    third = "CVE-2024-21272-mysql-connector-python"
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert (await put(client, admin, project.id, "sarif_upload")).status_code == 200
    mysql = by_rule(project.id)[third]
    [one] = _episodes_of(mysql.id)
    assert (one.open_cause, one.measured_from) == ("first_detected", mysql.sla_started_at)

    # Away, the finding goes while secondary, back: the switch closes it.
    assert (await put(client, admin, project.id, "self_scan", reason="away")).status_code == 200
    await asyncio.to_thread(upload, project.id, without(third), gate="sca", hours=1)
    assert (await put(client, admin, project.id, "sarif_upload", reason="b")).status_code == 200
    assert by_rule(project.id)[third].status == "fixed"
    [one] = _episodes_of(mysql.id)
    assert (one.close_kind, one.reversed_at) == ("closed_by_config", None)

    # Away, it comes back while secondary, back: the switch reopens it.
    assert (await put(client, admin, project.id, "self_scan", reason="again")).status_code == 200
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=2)
    assert (await put(client, admin, project.id, "sarif_upload", reason="c")).status_code == 200
    assert by_rule(project.id)[third].status == "new"
    one, two = _episodes_of(mysql.id)
    assert one.reversed_at is not None and one.reversed_at == two.opened_at
    assert (two.open_cause, two.recorded_at) == ("reversed_by_config", None)
    assert two.measured_from == one.measured_from


async def test_a_switch_close_and_its_reversal_cannot_avoid_a_missed_deadline(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unit 5-01b, rule 5 (open, close by config, revert, miss): a switch's
    close writes no deadline outcome, and the episode the switch back reopens
    is judged on the finding's first deadline, so switching back and forth
    does not move it."""
    from datetime import timedelta

    from models.security_finding_deadline_outcome import SecurityFindingDeadlineOutcome as O
    from services.finding_deadlines import judge_deadlines

    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "100/minute")
    project, admin = world.project, world.people["group_admin"]
    third = "CVE-2024-21272-mysql-connector-python"
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert (await put(client, admin, project.id, "sarif_upload")).status_code == 200
    first_due = by_rule(project.id)[third].due_on
    assert first_due is not None

    def outcomes() -> list[Any]:
        with sync_session_scope() as session:
            found = list(session.execute(select(O).where(O.project_id == project.id)).scalars())
            session.expunge_all()
        return found

    assert (await put(client, admin, project.id, "self_scan", reason="away")).status_code == 200
    await asyncio.to_thread(upload, project.id, without(third), gate="sca", hours=1)
    assert (await put(client, admin, project.id, "sarif_upload", reason="b")).status_code == 200
    mysql = by_rule(project.id)[third]
    [one] = _episodes_of(mysql.id)
    assert one.close_kind == "closed_by_config"
    assert outcomes() == []  # a switch's close is not judged

    assert (await put(client, admin, project.id, "self_scan", reason="again")).status_code == 200
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=2)
    assert (await put(client, admin, project.id, "sarif_upload", reason="c")).status_code == 200
    one, two = _episodes_of(mysql.id)
    assert (two.open_cause, two.recorded_at) == ("reversed_by_config", None)
    assert by_rule(project.id)[third].due_on == first_due

    with sync_session_scope() as session:
        judge_deadlines(session, today=first_due)
    assert [o for o in outcomes() if o.episode_id in (one.id, two.id)] == []
    with sync_session_scope() as session:
        judge_deadlines(session, today=first_due + timedelta(days=1))
    [row] = [o for o in outcomes() if o.episode_id in (one.id, two.id)]
    assert (row.episode_id, row.outcome, row.due_on, row.overdue_at_start) == (
        two.id,
        "missed",
        first_due,
        False,
    )


@pytest.mark.parametrize("passed", [False, True], ids=["ahead", "passed"])
async def test_a_switch_back_is_judged_on_the_deadline_in_force_at_the_switch_close(
    client: AsyncClient,
    world: World,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    passed: bool,
) -> None:
    """Unit 5-01b review H3: the switch's close keeps the deadline in force
    (``due_on_at_close``; the secondary source had cleared ``due_on``).
    Ahead: the windows grow while the finding is closed, and the reopened
    episode is still judged on the kept deadline. Passed: the deadline is
    over before the switch away, which writes ``missed`` before it clears
    the deadline, and nothing later in the chain writes again."""
    from datetime import UTC, timedelta

    from models.security_finding_deadline_outcome import SecurityFindingDeadlineOutcome as O
    from services.finding_deadlines import judge_deadlines
    from services.security_finding_sla import refresh_all

    def days(n: int) -> None:
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            monkeypatch.setenv(f"SECURITY_FINDING_SLA_DAYS_SCA_{severity}", str(n))

    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "100/minute")
    project, admin = world.project, world.people["group_admin"]
    third = "CVE-2024-21272-mysql-connector-python"
    await portal_scanned(db_factory, project)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert (await put(client, admin, project.id, "sarif_upload")).status_code == 200
    today = datetime.now(tz=UTC).date()
    if passed:
        # The clock started long ago (a row, not the time, is moved).
        with sync_session_scope() as session:
            session.execute(
                update(SecurityFinding)
                .where(SecurityFinding.id == by_rule(project.id)[third].id)
                .values(sla_started_at=SecurityFinding.sla_started_at - timedelta(days=400))
            )
            session.commit()
        assert refresh_all(today=today).failed == 0
    first_due = by_rule(project.id)[third].due_on
    assert first_due is not None and (first_due < today) is passed

    def outcomes() -> list[Any]:
        with sync_session_scope() as session:
            found = list(session.execute(select(O).where(O.project_id == project.id)).scalars())
            session.expunge_all()
        return found

    assert (await put(client, admin, project.id, "self_scan", reason="away")).status_code == 200
    assert refresh_all(today=today).failed == 0
    await asyncio.to_thread(upload, project.id, without(third), gate="sca", hours=1)
    assert (await put(client, admin, project.id, "sarif_upload", reason="b")).status_code == 200
    mysql = by_rule(project.id)[third]
    [one] = _episodes_of(mysql.id)
    if not passed:
        assert (one.close_kind, one.due_on_at_close) == ("closed_by_config", first_due)
        days(900)
        assert refresh_all(today=today).failed == 0

    assert (await put(client, admin, project.id, "self_scan", reason="again")).status_code == 200
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=2)
    assert (await put(client, admin, project.id, "sarif_upload", reason="c")).status_code == 200
    one, two = _episodes_of(mysql.id)
    assert two.open_cause == "reversed_by_config"
    mine = [o for o in outcomes() if o.episode_id in (one.id, two.id)]
    if passed:
        [row] = mine
        assert (row.episode_id, row.outcome, row.due_on, row.decided_on) == (
            one.id,
            "missed",
            first_due,
            today,
        )
        with sync_session_scope() as session:
            judge_deadlines(session, today=today + timedelta(days=1))
        assert [o.id for o in outcomes() if o.episode_id in (one.id, two.id)] == [row.id]
        return
    assert mine == []
    later = by_rule(project.id)[third].due_on
    assert later is not None and later > first_due  # the finding's deadline moved
    with sync_session_scope() as session:
        judge_deadlines(session, today=first_due + timedelta(days=1))
    [row] = [o for o in outcomes() if o.episode_id in (one.id, two.id)]
    assert (row.episode_id, row.outcome, row.due_on) == (two.id, "missed", first_due)
