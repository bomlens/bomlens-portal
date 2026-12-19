# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``risk_v2`` of the overview and governance responses on real Postgres
(stage 3, unit 3-08).

Pins: an unknown axis is null and never zero (never run, last run failed, or
findings not judged), a gate declared not applicable has no axis, each axis
reads its own gate's open findings, the v1 fields do not move, and the field
exists only while ``RISK_V2_ENABLED`` is on.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any

import httpx
import pytest
from openpyxl import load_workbook
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from models import (
    Project,
    ProjectSecurityCheckSetting,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityFinding,
)
from services import risk_score
from services.risk_v2 import project_risk_v2
from services.sca_portal_judgment import TOOL_FAMILY
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_scan, make_user, unique_suffix
from tests._security_check_ingest import ingest_run, seed_upload
from tests.integration.test_project_governance_api import (
    _critical_finding,
    _login,
    _team_project,
    _user_with_password,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

GATES = tuple(risk_score.AXIS_BY_CHECK_TYPE)
NOW = datetime.now(tz=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def switches(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("RISK_V2_ENABLED", "true")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        yield s
    await engine.dispose()


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    from main import app

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


async def _project(session: AsyncSession) -> uuid.UUID:
    _, _, project = await _team_project(session)
    project_id: uuid.UUID = project.id
    return project_id


async def _run(
    session: AsyncSession,
    project_id: uuid.UUID,
    gate: str,
    *,
    ok: bool = True,
    hours_ago: float = 1,
    source: str = "sarif_upload",
    tool_family: str | None = None,
) -> None:
    document: dict[str, Any] = (
        {"document_sha256": "0" * 64, "document_bytes": 1, "ingest_task_id": str(uuid.uuid4())}
        if source == "sarif_upload"
        else {}
    )
    session.add(
        SecurityCheckRun(
            **document,
            project_id=project_id,
            check_type=gate,
            source=source,
            tool_family=tool_family,
            processing_status="completed" if ok else "failed",
            processing_failure_code=None if ok else "original_missing",
            baseline_eligible=ok,
            baseline_ineligible_reasons=[] if ok else ["pull_request_trigger"],
            received_at=NOW - timedelta(hours=hours_ago),
        )
    )
    await session.commit()


async def _flag(
    session: AsyncSession, project_id: uuid.UUID, gate: str, *, cut_over: bool = False
) -> None:
    session.add(
        SecurityCheckJudgmentState(
            project_id=project_id,
            check_type=gate,
            initial_calc_completed_at=NOW,
            sca_verdict_cutover_at=NOW if cut_over else None,
        )
    )
    await session.commit()


async def _finding(
    session: AsyncSession,
    project_id: uuid.UUID,
    gate: str,
    severity: str,
    *,
    status: str | None = "new",
    **columns: Any,
) -> None:
    values: dict[str, Any] = {
        "project_id": project_id,
        "check_type": gate,
        "fingerprint": uuid.uuid4().hex * 2,
        "tool_family": None if gate in ("sca", "container") else "fixture",
        "fingerprint_version": 1,
        "rule_id": f"rule-{unique_suffix()}",
        "fingerprint_basis": "package" if gate in ("sca", "container") else "line",
        "severity": severity,
        "first_seen_at": NOW,
        "last_seen_at": NOW,
        "status": status,
    }
    if status == "fixed":
        values["resolved_at"] = NOW
    values.update(columns)
    session.add(SecurityFinding(**values))
    await session.commit()


async def _ready(session: AsyncSession, project_id: uuid.UUID, gate: str) -> None:
    """A successful run of a judged gate."""
    await _run(session, project_id, gate)
    await _flag(session, project_id, gate)


async def _axes(session: AsyncSession, project_id: uuid.UUID, **kwargs: Any) -> dict[str, Any]:
    result = await project_risk_v2(
        session, project_id, license_distribution=kwargs.pop("licenses", None), **kwargs
    )
    return {a.axis: (a.state, a.score) for a in result.axes}


# ---------------------------------------------------------------------------
# Unknown is not zero
# ---------------------------------------------------------------------------


async def test_a_project_nothing_ran_on_is_unknown_on_every_axis(
    session: AsyncSession,
) -> None:
    result = await project_risk_v2(session, await _project(session), license_distribution=None)

    assert [a.axis for a in result.axes] == list(risk_score.RISK_AXIS_VALUES)
    assert {a.state for a in result.axes} == {"never"}
    assert [a.score for a in result.axes] == [None] * 7
    assert result.overall is None
    assert result.unknown_axes == 7


@pytest.mark.parametrize("gate", GATES)
async def test_a_judged_gate_with_nothing_open_scores_zero(
    session: AsyncSession, gate: str
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, gate)

    result = await project_risk_v2(session, project_id, license_distribution=None)
    axis = risk_score.AXIS_BY_CHECK_TYPE[gate]
    by_axis: dict[str, float | None] = {a.axis: a.score for a in result.axes}

    assert by_axis.pop(axis) == 0.0
    assert set(by_axis.values()) == {None}
    assert result.overall == 0.0
    assert result.unknown_axes == 6


@pytest.mark.parametrize("gate", GATES)
async def test_each_axis_reads_its_own_gate(session: AsyncSession, gate: str) -> None:
    project_id = await _project(session)
    for other in GATES:
        await _ready(session, project_id, other)
    await _finding(session, project_id, gate, "medium")

    axes = await _axes(session, project_id)

    expected = 50.0 if gate == "secret_detection" else 29.8
    mine = axes.pop(risk_score.AXIS_BY_CHECK_TYPE[gate])
    assert mine == ("covered", expected)
    axes.pop("license")
    assert set(axes.values()) == {("covered", 0.0)}


@pytest.mark.parametrize("gate", GATES)
async def test_a_gate_whose_last_run_failed_is_unknown_despite_open_findings(
    session: AsyncSession, gate: str
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, gate)
    await _finding(session, project_id, gate, "critical")
    await _run(session, project_id, gate, ok=False, hours_ago=0)

    axes = await _axes(session, project_id)

    assert axes[risk_score.AXIS_BY_CHECK_TYPE[gate]] == ("failed", None)


async def test_a_stale_gate_keeps_its_score(session: AsyncSession) -> None:
    project_id = await _project(session)
    await _run(session, project_id, "sast", hours_ago=24 * 400)
    await _flag(session, project_id, "sast")
    await _finding(session, project_id, "sast", "high")

    assert (await _axes(session, project_id))["code"] == ("stale", 54.8)


async def test_findings_not_yet_judged_leave_the_axis_unknown(session: AsyncSession) -> None:
    """Rows of a pair without its first calculation have no status, so counting
    the open ones would report a clean gate."""
    project_id = await _project(session)
    await _run(session, project_id, "sast")
    await _finding(session, project_id, "sast", "critical", status=None)

    assert (await _axes(session, project_id))["code"] == ("covered", None)


async def test_with_the_findings_workflow_off_no_gate_is_known(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    project_id = await _project(session)
    for gate in GATES:
        await _ready(session, project_id, gate)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")

    axes = await _axes(session, project_id)

    axes.pop("license")
    assert set(axes.values()) == {("covered", None)}


async def test_a_secret_gate_needs_no_first_calculation(session: AsyncSession) -> None:
    project_id = await _project(session)
    await _run(session, project_id, "secret_detection")

    assert (await _axes(session, project_id))["secret"] == ("covered", 0.0)


async def test_a_gate_the_portal_judges_needs_a_judged_portal_run(
    session: AsyncSession,
) -> None:
    """With a succeeded portal scan the portal's scan is the dependency
    baseline; a run without a verdict unit judged nothing."""
    _, _, project = await _team_project(session)
    await make_scan(session, project=project, status="succeeded")
    await _flag(session, project.id, "sca", cut_over=True)
    await _run(session, project.id, "sca", source="self_scan")
    assert (await _axes(session, project.id))["dependency"] == ("covered", None)

    await _run(session, project.id, "sca", source="self_scan", tool_family=TOOL_FAMILY)
    await _finding(session, project.id, "sca", "high", observed_by=["portal"])
    # A row only an upload reports is the secondary source and is not counted.
    await _finding(session, project.id, "sca", "critical", observed_by=["sarif"])

    assert (await _axes(session, project.id))["dependency"] == ("covered", 54.8)


async def test_a_portal_observation_in_an_upload_pair_is_not_counted(
    session: AsyncSession,
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, "container")
    session.add(
        ProjectSecurityCheckSetting(
            project_id=project_id,
            check_type="container",
            baseline_source="sarif_upload",
            baseline_source_origin="pinned",
            baseline_source_reason="uploads",
            baseline_source_changed_at=NOW,
        )
    )
    await session.commit()
    await _finding(session, project_id, "container", "critical", observed_by=["portal"])

    assert (await _axes(session, project_id))["container"] == ("covered", 0.0)


@pytest.mark.parametrize("gate", GATES)
async def test_an_axis_whose_only_open_finding_is_unknown_is_above_zero(
    session: AsyncSession, gate: str
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, gate)
    await _finding(session, project_id, gate, "unknown")

    state, score = (await _axes(session, project_id))[risk_score.AXIS_BY_CHECK_TYPE[gate]]

    assert state == "covered"
    assert score == (50.0 if gate == "secret_detection" else 29.8)


async def test_every_axis_carries_the_reason_for_a_missing_score(
    session: AsyncSession,
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, "sca")
    await _run(session, project_id, "sast")
    await _run(session, project_id, "iac", ok=False)

    result = await project_risk_v2(session, project_id, license_distribution=None)
    reasons = {a.axis: (a.score, a.reason) for a in result.axes}

    assert reasons["dependency"] == (0.0, None)
    assert reasons["code"] == (None, "not_judged")
    assert reasons["configuration"] == (None, "failed")
    assert reasons["container"] == (None, "never")
    assert reasons["license"] == (None, "never")


async def test_the_open_count_reads_each_pairs_source_once(session: AsyncSession) -> None:
    """A subquery run per finding row inflated the cost estimate until
    PostgreSQL compiled the statement (JIT), which cost far more than running
    it. Every subquery of the count must be evaluated once per statement."""
    project_id = await _project(session)
    captured: list[tuple[str, Any]] = []

    def grab(_c: Any, _cur: Any, statement: str, parameters: Any, *_: Any) -> None:
        if "FROM security_findings" in statement and "count(*)" in statement:
            captured.append((statement, parameters))

    connection = await session.connection()
    event.listen(connection.sync_connection, "before_cursor_execute", grab)
    try:
        await project_risk_v2(session, project_id, license_distribution=None)
    finally:
        event.remove(connection.sync_connection, "before_cursor_execute", grab)

    assert len(captured) == 1
    statement, parameters = captured[0]
    plan = (await connection.exec_driver_sql("EXPLAIN " + statement, parameters)).scalars().all()
    assert "InitPlan" in "\n".join(plan)
    assert "SubPlan" not in "\n".join(plan), "\n".join(plan)


async def test_a_secret_stored_without_a_status_is_not_judged(session: AsyncSession) -> None:
    """Uploads stored while the findings workflow was off carry no status."""
    project_id = await _project(session)
    await _run(session, project_id, "secret_detection")
    await _finding(session, project_id, "secret_detection", "high", status=None)

    result = await project_risk_v2(session, project_id, license_distribution=None)
    secret = next(a for a in result.axes if a.axis == "secret")

    assert (secret.state, secret.score, secret.reason) == ("covered", None, "not_judged")


async def test_a_counted_open_secret_is_not_hidden_by_an_unjudged_one(
    session: AsyncSession,
) -> None:
    """The open one already puts the axis at the floor or above: unknown rows
    can only raise it, so the score stays instead of turning unknown."""
    project_id = await _project(session)
    await _run(session, project_id, "secret_detection")
    await _finding(session, project_id, "secret_detection", "critical")
    await _finding(session, project_id, "secret_detection", "low", status=None)

    state, score = (await _axes(session, project_id))["secret"]

    assert state == "covered"
    assert score is not None and score >= risk_score.SECRET_FLOOR


async def test_an_unjudged_row_of_another_gate_or_project_leaves_the_secret_axis(
    session: AsyncSession,
) -> None:
    project_id = await _project(session)
    other = await _project(session)
    await _run(session, project_id, "secret_detection")
    await _finding(session, project_id, "sast", "high", status=None)
    await _finding(session, other, "secret_detection", "high", status=None)

    assert (await _axes(session, project_id))["secret"] == ("covered", 0.0)


@pytest.mark.parametrize("hours_ago", [1, 24 * 400], ids=["covered", "stale"])
async def test_a_licence_axis_without_a_distribution_reads_never(
    session: AsyncSession, hours_ago: int
) -> None:
    project_id = await _project(session)
    project = await session.get(Project, project_id)
    assert project is not None
    scan = await make_scan(session, project=project, status="succeeded")
    scan.completed_at = NOW - timedelta(hours=hours_ago)
    await session.commit()

    with_licences = await project_risk_v2(
        session, project_id, license_distribution={"allowed": 1}
    )
    without = await project_risk_v2(session, project_id, license_distribution=None)

    assert with_licences.axes[-1].state in ("covered", "stale")
    licence = without.axes[-1]
    assert (licence.axis, licence.state, licence.score, licence.reason) == (
        "license",
        "never",
        None,
        "never",
    )


# ---------------------------------------------------------------------------
# Which findings are open
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["not_affected", "false_positive", "fixed"])
@pytest.mark.parametrize("gate", ["sca", "sast"])
async def test_a_closed_finding_leaves_the_score(
    session: AsyncSession, gate: str, status: str
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, gate)
    await _finding(session, project_id, gate, "critical", status=status)

    assert (await _axes(session, project_id))[risk_score.AXIS_BY_CHECK_TYPE[gate]] == (
        "covered",
        0.0,
    )


@pytest.mark.parametrize(("gate", "expected"), [("sca", 80.0), ("sast", 0.0)])
async def test_a_suppressed_package_finding_stays_open(
    session: AsyncSession, gate: str, expected: float
) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, gate)
    await _finding(session, project_id, gate, "critical", status="suppressed")

    assert (await _axes(session, project_id))[risk_score.AXIS_BY_CHECK_TYPE[gate]] == (
        "covered",
        expected,
    )


# ---------------------------------------------------------------------------
# Not applicable, licence, overall
# ---------------------------------------------------------------------------


async def test_a_gate_declared_not_applicable_has_no_axis(session: AsyncSession) -> None:
    project_id = await _project(session)
    author = await make_user(session)
    session.add(
        ProjectSecurityCheckSetting(
            project_id=project_id,
            check_type="dast",
            not_applicable=True,
            reason="library only",
            updated_by_user_id=author.id,
        )
    )
    await session.commit()

    result = await project_risk_v2(session, project_id, license_distribution=None)

    assert [a.axis for a in result.axes] == [
        a for a in risk_score.RISK_AXIS_VALUES if a != "runtime"
    ]
    assert result.unknown_axes == 6


async def test_the_licence_axis_follows_the_portal_scans(session: AsyncSession) -> None:
    _, _, project = await _team_project(session)
    licenses = {"forbidden": 1}
    await make_scan(
        session, project=project, status="succeeded", created_at=NOW - timedelta(hours=2)
    )
    expected = risk_score.license_score(licenses)

    assert (await _axes(session, project.id, licenses=licenses))["license"] == (
        "covered",
        expected,
    )
    result = await project_risk_v2(session, project.id, license_distribution=licenses)
    assert result.overall == expected

    await make_scan(session, project=project, status="failed", created_at=NOW)
    assert (await _axes(session, project.id, licenses=licenses))["license"] == ("failed", None)


async def test_the_overall_score_is_the_worst_known_axis(session: AsyncSession) -> None:
    project_id = await _project(session)
    await _ready(session, project_id, "sast")
    await _ready(session, project_id, "iac")
    await _finding(session, project_id, "sast", "low")
    await _finding(session, project_id, "iac", "high")

    result = await project_risk_v2(session, project_id, license_distribution=None)

    assert result.overall == 54.8


async def test_real_uploads_are_judged_and_scored(session: AsyncSession) -> None:
    """Through the real ingest: a first baseline upload makes the pair judged,
    a pull request upload alone does not."""
    project_id = await _project(session)
    for gate, name, reasons in (
        ("sast", fx.SEMGREP, ()),
        ("iac", fx.CHECKOV, ("pull_request_trigger",)),
    ):
        run_id = seed_upload(
            project_id,
            (fx.FIXTURES / name).read_bytes(),
            check_type=gate,
            reasons=reasons,
            ref="main" if not reasons else "pr-7",
            trigger="push" if not reasons else "pull_request",
        )
        assert ingest_run(run_id)["status"] == "completed"

    axes = await _axes(session, project_id)

    state, score = axes["code"]
    assert state == "covered"
    assert score is not None and score > 0
    assert axes["configuration"] == ("covered", None)


# ---------------------------------------------------------------------------
# The responses
# ---------------------------------------------------------------------------


async def _scanned_member(
    client: httpx.AsyncClient, session: AsyncSession
) -> tuple[Any, dict[str, str], uuid.UUID]:
    team, _, project = await _team_project(session)
    scan = await make_scan(
        session, project=project, status="succeeded", created_at=NOW - timedelta(hours=1)
    )
    await _critical_finding(session, scan_id=scan.id)
    member = await _user_with_password(session)
    await make_membership(session, user=member, team=team, role="developer")
    token = await _login(client, member.email)
    return project, {"Authorization": f"Bearer {token}"}, scan.id


@pytest.mark.parametrize("path", ["overview", "governance"])
async def test_v1_fields_do_not_move_and_the_field_follows_the_switch(
    client: httpx.AsyncClient,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
) -> None:
    project, headers, _ = await _scanned_member(client, session)
    url = f"/v1/projects/{project.id}/{path}"

    monkeypatch.setenv("RISK_V2_ENABLED", "false")
    before = await client.get(url, headers=headers)
    monkeypatch.setenv("RISK_V2_ENABLED", "true")
    after = await client.get(url, headers=headers)

    assert before.status_code == after.status_code == 200
    body = after.json()
    risk_v2 = body.pop("risk_v2")
    assert "risk_v2" not in before.json()
    # Same keys, same order, same values: the v1 part is byte for byte.
    assert json.dumps(body) == json.dumps(before.json())
    assert body["risk_score"] == 80.0
    assert risk_v2["model"] == "v2"
    # A scan row without a run record leaves the dependency gate "never" while
    # the licence axis is known.
    by_axis = {a["axis"]: a for a in risk_v2["axes"]}
    assert by_axis["dependency"]["score"] is None
    assert by_axis["dependency"]["reason"] == "never"
    assert by_axis["license"]["reason"] is None
    assert by_axis["license"]["score"] is not None
    assert risk_v2["unknown_axes"] == 6


async def test_a_pinned_snapshot_has_no_v2(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    project, headers, scan_id = await _scanned_member(client, session)

    response = await client.get(
        f"/v1/projects/{project.id}/overview?scan_id={scan_id}", headers=headers
    )

    assert response.status_code == 200
    assert "risk_v2" not in response.json()


async def test_another_teams_project_is_refused_before_anything_is_computed(
    client: httpx.AsyncClient, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, member, _ = await _scanned_member(client, session)
    computed: list[uuid.UUID] = []

    async def spy(db: AsyncSession, project_id: uuid.UUID, **kwargs: Any) -> Any:
        computed.append(project_id)
        return await project_risk_v2(db, project_id, **kwargs)

    monkeypatch.setattr("api.v1.projects.project_risk_v2", spy)
    monkeypatch.setattr("services.project_governance_service.project_risk_v2", spy)
    outsider = await _user_with_password(session)
    token = await _login(client, outsider.email)

    for path in ("overview", "governance"):
        response = await client.get(
            f"/v1/projects/{project.id}/{path}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 403, path
        assert computed == [], path

    # The spy does see the call of a member, so an empty list means something.
    for path in ("overview", "governance"):
        response = await client.get(f"/v1/projects/{project.id}/{path}", headers=member)
        assert response.status_code == 200, path
    assert computed == [project.id, project.id]


async def test_releases_comparison_and_reports_say_v1(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    project, headers, scan_id = await _scanned_member(client, session)
    base = f"/v1/projects/{project.id}"

    releases = await client.get(f"{base}/releases", headers=headers)
    assert releases.status_code == 200, releases.text
    assert [r["risk_model"] for r in releases.json()["items"]] == ["v1"]
    diff = await client.get(f"{base}/diff?base={scan_id}&target={scan_id}", headers=headers)
    assert diff.status_code == 200, diff.text
    assert diff.json()["risk_model"] == "v1"
    xlsx = await client.get(f"{base}/vulnerability-report.xlsx", headers=headers)
    assert xlsx.status_code == 200
    assert xlsx.headers["x-risk-model"] == "v1"
    rows = [
        tuple(c.value for c in row)
        for row in load_workbook(BytesIO(xlsx.content))["Overview"].iter_rows()
    ]
    assert rows[3][0] == "Risk score"
    assert rows[-1] == ("Risk model", "v1")


def test_the_pdf_document_names_the_model() -> None:
    from services.report_service import _render_risk_summary

    assert "Risk model: v1" in _render_risk_summary(80.0, 3)

