# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Baseline source of the SCA and container checks (unit 2a-13) on real Postgres.

Every request goes through the real routes, every run through the real ingest
path (``run_ingest``) with the recorded grype output of
``tests/fixtures/sarif`` (hardening rules 3 and 6), and every assertion reads
committed rows through a session that did not write them.

The lifecycle test walks the plan's sequence (rule 5): the portal scans the
project, so SARIF uploads are secondary (A); a Group Admin pins SARIF (B);
then the portal's own scan again (A); then SARIF again (B). Each step checks
the states, where the SLA starts, and the audit rows.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from api.v1.security_check_projects import router as projects_router
from api.v1.security_findings import router as findings_router
from core.db import sync_session_scope
from models import AuditLog, Project, ProjectSecurityCheckSetting, SecurityFinding, User
from services.security_check_baseline_source import (
    AUDIT_REASON_FINDING,
    AUDIT_REASON_SWITCHED,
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
    app = build_app()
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
        headers={"authorization": f"Bearer {jwt_for(who)}"},
    )


async def get(client: AsyncClient, who: User, path: str, params: Any = None) -> Response:
    return await client.get(
        path, params=params, headers={"authorization": f"Bearer {jwt_for(who)}"}
    )


async def portal_scanned(db_factory: async_sessionmaker[Any], project: Project) -> None:
    async with db_factory() as session:
        await make_scan(session, project=project, kind="source", status="succeeded")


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


async def test_the_same_value_again_changes_nothing(client: AsyncClient, world: World) -> None:
    admin = world.people["group_admin"]
    first = await put(client, admin, world.project.id, "self_scan", reason="first")
    assert first.status_code == 200
    changed_at = setting(world.project.id).baseline_source_changed_at  # type: ignore[union-attr]
    again = await put(client, admin, world.project.id, "self_scan", reason="second")
    assert again.status_code == 200
    body = again.json()
    assert (body["switched_at"], body["findings_rederived"], body["reason"]) == (
        None,
        False,
        "first",
    )
    row = setting(world.project.id)
    assert row is not None and row.baseline_source_changed_at == changed_at
    assert len(listener_rows(world.project.id)) == 1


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
    assert audits(project.id, reason=AUDIT_REASON_SWITCHED) == []
    assert len(listener_rows(project.id)) == 1
    assert {f.status for f in findings_of(project.id)} == {None}


async def test_a_row_made_for_the_source_keeps_the_declaration_empty(
    client: AsyncClient, world: World
) -> None:
    """``reason`` belongs to the applicability declaration (0107)."""
    admin = world.people["group_admin"]
    assert (
        await put(client, admin, world.project.id, "self_scan", gate="container")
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
    assert (row.not_applicable, row.reason, row.baseline_source) == (True, "no images", "self_scan")


# ---------------------------------------------------------------------------
# The lifecycle: A -> B -> A -> B
# ---------------------------------------------------------------------------


async def test_switching_back_and_forth(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    project, admin = world.project, world.people["group_admin"]
    await portal_scanned(db_factory, project)

    # A, automatic: the uploads are secondary and get no state (R14).
    first = await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    received = get_run(first).received_at
    rows = by_rule(project.id)
    assert len(rows) == 13 and {f.status for f in rows.values()} == {None}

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
    assert len(listener_rows(project.id)) == 1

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


async def test_the_automatic_rule_again_is_a_switch_too(
    client: AsyncClient, world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Null goes back to the automatic rule, which is the portal here."""
    project, admin = world.project, world.people["group_admin"]
    await portal_scanned(db_factory, project)
    assert (await put(client, admin, project.id, "sarif_upload")).json()["switched_at"]
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert {f.status for f in findings_of(project.id)} == {"new"}
    body = (await put(client, admin, project.id, None)).json()
    assert (body["baseline_source"], body["configured_source"]) == ("self_scan", None)
    assert body["switched_at"] is not None
    row = setting(project.id)
    assert row is not None and row.baseline_source is None
    assert row.baseline_source_reason == "the team triages in CI"
    await asyncio.to_thread(upload, project.id, without(LOG4SHELL), gate="sca", hours=1)
    assert by_rule(project.id)[LOG4SHELL].status == "new"


# ---------------------------------------------------------------------------
# Live ingestion and the first calculation read the setting
# ---------------------------------------------------------------------------


async def test_a_pinned_portal_source_makes_uploads_secondary(
    client: AsyncClient, world: World
) -> None:
    """No portal scan, but a Group Admin pinned it: R14 holds."""
    project = world.project
    body = (await put(client, world.people["group_admin"], project.id, "self_scan")).json()
    # Nothing to re-derive: the check has no findings yet and no flag.
    assert (body["switched_at"] is not None, body["findings_rederived"]) == (True, False)
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    assert {f.status for f in findings_of(project.id)} == {None}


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
        await put(client, world.people["group_admin"], project.id, "self_scan", gate="container")
    ).status_code == 200


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


def test_live_constraints_list_the_vocabulary() -> None:
    from models.security_check_vocab import BASELINE_SOURCE_CHECK_TYPES, BASELINE_SOURCE_VALUES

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
    assert all(f"'{v}'" in source for v in BASELINE_SOURCE_VALUES), source
    assert source.count("'") == 2 * len(BASELINE_SOURCE_VALUES), source
    assert all(f"'{v}'" in gate for v in BASELINE_SOURCE_CHECK_TYPES), gate
    assert gate.count("'") == 2 * len(BASELINE_SOURCE_CHECK_TYPES), gate


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"check_type": "sast", "baseline_source": "self_scan"}, "baseline_source_gate"),
        ({"baseline_source": "portal"}, "baseline_source"),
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
