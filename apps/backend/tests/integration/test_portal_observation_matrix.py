# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stage 2b-02: a row only the portal's own scan has seen stays out of stage 2a.

Unit 2b-02 creates a finding identity row for every package finding of the
portal's own scans. Until the pair is cut over with the portal's scan as its
source, such a row is an observation and nothing of stage 2a may show it or
act on it (``portal_observation_condition``, D2b-10). This module runs every
stage 2a path that reads ``security_findings`` without going through an
upload's occurrences or targets, on real Postgres, in a matrix of the pair's
state: cut over or not, times the three ways the source in effect is set
(the automatic rule with no portal history, which gives ``sarif_upload``; a
pinned ``self_scan``; a pinned ``sarif_upload``).

Each case holds two rows that differ only in ``observed_by``: the portal row
and an upload's row. The upload's row is the control: a path that shows it
proves the path would have shown the portal row too but for the condition, so
no assertion here passes for a reason other than the one it names (rule 7).

Two groups of paths:

* the finding paths (lists, detail, the write lookups, the judgment input,
  the source switch, the exception request, the secondary count) show the
  portal row only when the portal judges the pair; the approval lookup also
  shows it on any cut-over pair (unit 2b-08c: its verdict is the SCA
  finding's);
* the exception and hold-alert paths also skip every finding of a pair
  whose uploads are secondary (2a-13, R14), so they show the portal row in no
  case until unit 2b-11 moves them to the row level rule;
* the SLA paths (the refresh and the crossed-deadline alert) moved to the row
  level rule in unit 2b-09b: they show the portal row when the portal judges
  the pair, and the upload's row only when the uploads are not secondary.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import CurrentUser
from models import (
    FindingException,
    ProjectSecurityCheckSetting,
    SecurityCheckJudgmentState,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_ingest import seed_upload

pytestmark = pytest.mark.integration

RULE = "CVE-2026-49999"
CUT_OVER = (False, True)
SOURCES = ("automatic", "self_scan", "sarif_upload")
CASES = [(cut, source) for cut in CUT_OVER for source in SOURCES]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


@dataclass
class Case:
    cut_over: bool
    source: str
    project_id: uuid.UUID
    team_id: uuid.UUID
    user_id: uuid.UUID
    approver_id: uuid.UUID
    portal_id: uuid.UUID
    upload_id: uuid.UUID

    @property
    def effective(self) -> str:
        return "sarif_upload" if self.source == "automatic" else self.source

    @property
    def portal_judges(self) -> bool:
        return self.cut_over and self.effective == "self_scan"

    @property
    def secondary(self) -> bool:
        return self.effective == "self_scan"

    def actor(self) -> CurrentUser:
        return CurrentUser(
            id=self.user_id,
            email="matrix@example.invalid",
            role="super_admin",
            is_superuser=True,
        )


def _finding(session: Session, project_id: uuid.UUID, observed_by: list[str]) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    started = now - timedelta(days=400)
    table = SecurityFinding.__table__
    return session.execute(  # type: ignore[no-any-return]
        insert(table)
        .values(
            project_id=project_id,
            check_type="sca",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            rule_id=RULE,
            package_purl="pkg:npm/left-pad@1.0.0",
            vulnerability_ref=RULE,
            fingerprint_basis="package",
            severity="high",
            first_seen_at=started,
            last_seen_at=now,
            first_seen_baseline_at=started,
            last_seen_baseline_at=now,
            status="new",
            first_detected_at=started,
            sla_started_at=started,
            due_on=now.date() - timedelta(days=1),
            observed_by=observed_by,
            portal_last_seen_at=now if "portal" in observed_by else None,
        )
        .returning(table.c.id)
    ).scalar_one()


@pytest.fixture(params=CASES, ids=[f"cut_over={c}-{s}" for c, s in CASES])
async def case(request: pytest.FixtureRequest, db_factory: async_sessionmaker[Any]) -> Case:
    cut_over, source = request.param
    async with db_factory() as s:
        org = await make_organization(s)
        team = await make_team(s, organization=org)
        project = await make_project(s, team=team, git_url=None)
        user = await make_user(s, is_superuser=True)
        approver = await make_user(s)
        # The hold alert goes to the team admins; without one it says nothing.
        await make_membership(s, user=user, team=team, role="group_admin")
        ids = (project.id, team.id, user.id, approver.id)
    project_id, team_id, user_id, approver_id = ids
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        # A judged pair has its state row either way; only the cutover
        # column tells the two apart.
        session.add(
            SecurityCheckJudgmentState(
                project_id=project_id,
                check_type="sca",
                initial_calc_completed_at=now,
                sca_verdict_cutover_at=now if cut_over else None,
            )
        )
        if source != "automatic":
            session.add(
                ProjectSecurityCheckSetting(
                    project_id=project_id,
                    check_type="sca",
                    baseline_source=source,
                    baseline_source_origin="pinned",
                    baseline_source_reason="Matrix case",
                    baseline_source_changed_at=now,
                )
            )
        session.flush()
        portal = _finding(session, project_id, ["portal"])
        upload = _finding(session, project_id, ["sarif"])
        session.commit()
    return Case(cut_over, source, project_id, team_id, user_id, approver_id, portal, upload)


def _shown(case: Case, ids: Any) -> dict[str, bool]:
    found = set(ids)
    return {"portal": case.portal_id in found, "upload": case.upload_id in found}


def _finding_paths(case: Case) -> dict[str, bool]:
    """What a finding path must show: the upload's row always, the portal row
    only when the portal judges the pair."""
    return {"portal": case.portal_judges, "upload": True}


def _approval_paths(case: Case) -> dict[str, bool]:
    """What the approval subject lookup must show (unit 2b-08c): the finding
    paths, and on a cut-over pair the portal row too. Its verdict is the SCA
    finding's whichever source judges the lifecycle, and a request on it is
    opened from the SCA finding."""
    return {"portal": case.portal_judges or case.cut_over, "upload": True}


def _sla_paths(case: Case) -> dict[str, bool]:
    """What an SLA path must show (unit 2b-09b): the portal row when the portal
    judges the pair, the upload's row when the uploads are not secondary."""
    return {"portal": case.portal_judges, "upload": not case.secondary}


def _secondary_paths(case: Case) -> dict[str, bool]:
    """What an SLA, exception or hold-alert path must show: nothing of a
    secondary pair, and never the portal row before unit 2b-11."""
    return {"portal": False, "upload": not case.secondary}


# ---------------------------------------------------------------------------
# Finding paths
# ---------------------------------------------------------------------------


async def test_list(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    from services.security_finding_read_service import FindingFilters, list_findings

    async with db_factory() as s:
        page = await list_findings(
            s, case.actor(), case.project_id, filters=FindingFilters(include_secondary=True)
        )
    assert _shown(case, [item.id for item in page.items]) == _finding_paths(case)


async def test_detail(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    from services.security_check_project_errors import FindingNotInProject
    from services.security_finding_read_service import finding_detail

    shown = []
    for finding_id in (case.portal_id, case.upload_id):
        async with db_factory() as s:
            try:
                await finding_detail(s, case.project_id, finding_id)
            except FindingNotInProject:
                continue
        shown.append(finding_id)
    assert _shown(case, shown) == _finding_paths(case)


async def test_write_lookup(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    from services.security_check_project_errors import FindingNotInProject
    from services.security_finding_write_service import _finding_in_project

    shown = []
    for finding_id in (case.portal_id, case.upload_id):
        async with db_factory() as s:
            try:
                await _finding_in_project(s, case.project_id, finding_id)
            except FindingNotInProject:
                continue
        shown.append(finding_id)
    assert _shown(case, shown) == _finding_paths(case)


async def test_bulk_write_rows(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    from services.security_finding_write_service import _rows_for_update

    async with db_factory() as s:
        rows = await _rows_for_update(s, case.project_id, [case.portal_id, case.upload_id])
        await s.rollback()
    assert _shown(case, rows) == _finding_paths(case)


async def test_bulk_write_with_the_lock_held(
    case: Case, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """While an upload holds the pair's judgment lock, a bulk write naming
    only the portal's observation is told it is not in the project (404) at
    once; it does not wait for the lock and answer 503. A visible finding
    waits, so the lock is what the 503 would come from."""
    from services import security_finding_write_service as writes
    from services.security_check_ingest_service import acquire_judgment_lock
    from services.security_check_project_errors import FindingBusy

    monkeypatch.setattr(writes, "security_finding_api_lock_timeout_seconds", lambda: 1)
    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, case.project_id, "sca")
        async with db_factory() as s:
            try:
                rows = await writes.bulk_transition(
                    s,
                    case.actor(),
                    case.project_id,
                    finding_ids=[case.portal_id],
                    secret=None,
                    target="analyzing",
                    justification=None,
                    revocation_confirmed=False,
                )
                outcome = rows[0].status_code
            except FindingBusy:
                outcome = 503
            await s.rollback()
        holder.rollback()
    assert outcome == (503 if case.portal_judges else 404)


async def test_approval_subject(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    from services.finding_approval_service import _SecurityFindingSubject

    subject = _SecurityFindingSubject()
    shown = []
    async with db_factory() as s:
        for finding_id in (case.portal_id, case.upload_id):
            if await subject.scope(s, finding_id) is not None:
                shown.append(finding_id)
    assert _shown(case, shown) == _approval_paths(case)


async def test_exception_request(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    """A finding exception names the finding; a hidden one is not in the project."""
    from schemas.finding_exception import ProjectExceptionCreate
    from services.finding_exception_service import create_project_exception
    from services.security_check_project_errors import FindingNotInProject

    hidden = []
    for finding_id in (case.portal_id, case.upload_id):
        body = ProjectExceptionCreate(
            scope_kind="finding",
            security_finding_id=finding_id,
            justification="Matrix probe of the observation-only rule",
            decision_kind="accept",
            expires_on=date.today() + timedelta(days=30),
        )
        async with db_factory() as s:
            try:
                await create_project_exception(s, case.actor(), case.project_id, body)
            except FindingNotInProject:
                hidden.append(finding_id)
            except Exception:  # noqa: BLE001 - any later refusal means it was found
                pass
            await s.rollback()
    shown = [i for i in (case.portal_id, case.upload_id) if i not in hidden]
    assert _shown(case, shown) == _finding_paths(case)


def test_judgment_input(case: Case) -> None:
    from services.security_finding_ingest import _finding_rows

    with sync_session_scope() as session:
        rows = _finding_rows(
            session, case.project_id, "sca", [case.portal_id, case.upload_id], secondary=False
        )
        session.rollback()
    assert _shown(case, rows) == _finding_paths(case)


def test_source_switch(case: Case, monkeypatch: pytest.MonkeyPatch) -> None:
    """Switching to the uploads brings their findings into the workflow; the
    portal's observation is not one of them."""
    from services import security_finding_ingest
    from services import security_finding_judgment as judgment
    from services.security_check_baseline_source import rederive_findings

    seen: list[uuid.UUID] = []

    def capture(*, findings: dict[uuid.UUID, Any], **_: Any) -> list[Any]:
        seen.extend(findings)
        return []

    monkeypatch.setattr(judgment, "judge_source_switch", capture)
    monkeypatch.setattr(security_finding_ingest, "write_finding_transitions", lambda *a, **k: None)
    with sync_session_scope() as session:
        rederive_findings(
            session,
            case.project_id,
            "sca",
            new_source="sarif_upload",
            switched_at=datetime.now(tz=UTC),
            audit=None,
        )
        session.rollback()
    assert _shown(case, seen) == _finding_paths(case)


def test_first_calculation(case: Case) -> None:
    """The first calculation counts the uploads' findings it cannot give a
    state; the portal's observation is not one of them."""
    from services.security_finding_initial_calc import calculate_pair

    with sync_session_scope() as session:
        session.execute(
            update(SecurityCheckJudgmentState)
            .where(SecurityCheckJudgmentState.project_id == case.project_id)
            .values(initial_calc_completed_at=None)
        )
        # Rows no baseline run has seen: no state, counted as without one.
        for observed_by in (["portal"], ["sarif"]):
            fid = _finding(session, case.project_id, observed_by)
            session.execute(
                update(SecurityFinding)
                .where(SecurityFinding.id == fid)
                .values(
                    status=None,
                    first_seen_baseline_at=None,
                    last_seen_baseline_at=None,
                    first_detected_at=None,
                    sla_started_at=None,
                    due_on=None,
                )
            )
        result = calculate_pair(session, case.project_id, "sca")
        session.rollback()
    assert result.without_state == 1 + int(case.portal_judges)


async def test_secondary_count(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    from services.security_check_baseline_source import gate_sources

    async with db_factory() as s:
        sources = {g.check_type: g for g in await gate_sources(s, case.project_id)}
    expected = 0
    if case.secondary:
        expected = 1 + (1 if case.portal_judges else 0)
    assert sources["sca"].secondary_total == expected


# ---------------------------------------------------------------------------
# SLA, exception and alert paths
# ---------------------------------------------------------------------------


def _due(case: Case) -> dict[uuid.UUID, date | None]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(SecurityFinding.id, SecurityFinding.due_on).where(
                SecurityFinding.project_id == case.project_id
            )
        ).all()
    return dict(rows)


def test_sla_refresh(case: Case) -> None:
    from services.security_finding_sla import refresh_pair

    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.project_id == case.project_id)
            .values(due_on=None)
        )
        refresh_pair(session, case.project_id, "sca", today=datetime.now(tz=UTC).date())
        session.commit()
    due = _due(case)
    assert _shown(case, [i for i, d in due.items() if d is not None]) == _sla_paths(case)


def test_sla_crossed_alert(case: Case) -> None:
    """The portal row's SCA deadline (first detection two days ago plus the
    30-day high window) is after the cutover, so the SCA sweep hands it over
    and this sweep reports it at the cutover (unit 2b-09b, plan 4.4)."""
    from tasks.security_finding_sla import crossed_counts

    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == case.portal_id)
            .values(first_detected_at=now - timedelta(days=2))
        )
        session.commit()
        counts = crossed_counts(session, start=now - timedelta(days=3), now=now, today=now.date())
    mine = [c for c in counts if c[0] == case.project_id]
    count = mine[0][3] if mine else 0
    expected = _sla_paths(case)
    assert count == int(expected["portal"]) + int(expected["upload"])


def test_exception_recompute(case: Case) -> None:
    from services.finding_exception_apply import recompute_pair

    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        session.add(
            FindingException(
                project_id=case.project_id,
                scope_kind="project_rule",
                check_type="sca",
                rule_id=RULE,
                justification="Matrix probe of the observation-only rule",
                decision_kind="accept",
                requested_by_user_id=case.user_id,
                approver_user_id=case.approver_id,
                approved_at=now,
                status="approved",
                expires_on=now.date() + timedelta(days=30),
                requested_at=now,
            )
        )
        session.flush()
        recompute_pair(session, case.project_id, "sca", today=now.date())
        recorded = session.execute(
            select(SecurityFinding.id).where(
                SecurityFinding.project_id == case.project_id,
                SecurityFinding.active_exception_id.is_not(None),
            )
        ).scalars()
        shown = list(recorded)
        session.rollback()
    assert _shown(case, shown) == _secondary_paths(case)


async def test_hold_alert(case: Case, db_factory: async_sessionmaker[Any]) -> None:
    """A held finding of an open hold is counted in the team admins' alert."""
    from services.security_check_alerts import _hold_alerts

    run_id = seed_upload(
        case.project_id,
        b"{}",
        check_type="sca",
        write_file=False,
        processing_status="completed",
        baseline_eligible=True,
    )
    with sync_session_scope() as session:
        unit = SecurityCheckUnit(
            project_id=case.project_id, check_type="sca", current_run_id=run_id
        )
        session.add(unit)
        session.flush()
        hold = SecurityFindingHold(
            project_id=case.project_id,
            check_type="sca",
            unit_id=unit.id,
            run_id=run_id,
            reason="drop",
            finding_count=2,
        )
        session.add(hold)
        session.flush()
        for finding_id in (case.portal_id, case.upload_id):
            session.add(
                SecurityFindingTarget(
                    finding_id=finding_id,
                    unit_id=unit.id,
                    project_id=case.project_id,
                    check_type="sca",
                    state="held",
                    hold_reason="drop",
                    hold_id=hold.id,
                )
            )
        session.commit()
    async with db_factory() as s:
        alerts = await _hold_alerts(s, datetime.now(tz=UTC))
    counted = {
        alert.params["finding_count"] for alert in alerts if alert.project_id == case.project_id
    }
    expected = _secondary_paths(case)
    total = int(expected["portal"]) + int(expected["upload"])
    assert counted == ({total} if total else set())
