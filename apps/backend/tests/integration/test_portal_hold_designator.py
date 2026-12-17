# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Separation of duties for releasing a portal unit's hold (unit 2b-11b).

A portal run has no baseline key designation. The person who asked for its
scan, pinned on the run when the self-scan link records it (or when the run
is first given its unit), takes the designator's place (contract 4.5): they
may not release a hold the run opened, nor agree to its release. A scan the
server started (webhook, poller) excludes nobody, so a Team Admin releases.
A run with nothing pinned leaves the release to a super admin, as an unknown
designator does. The pin is read from the run, never from ``scans``: the
exclusion survives retention deleting the scan row and the requester column
going NULL.

Every case runs the real writes (the self-scan link, the system scan path,
the release, the two-person decision) and reads the result back in a fresh
session, so a write that is not committed fails here (hardening rule 6).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from core.security import CurrentUser
from models import (
    GatePolicy,
    Project,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
)
from services import security_finding_holds as holds
from services.security_check_baseline_source import PORTAL_TOOL_FAMILY
from services.security_check_self_scan import record_self_scan_run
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

RULE = "CVE-2026-49998"
JUSTIFICATION = "The component was removed from the build on purpose"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


@dataclass
class Scene:
    organization_id: uuid.UUID
    project_id: uuid.UUID
    finding_id: uuid.UUID
    actors: dict[str, CurrentUser]


@pytest.fixture
async def scene(db_factory: async_sessionmaker[Any]) -> Scene:
    """A pair the portal judges (cut over, source ``self_scan``) with one
    open portal finding, and its people: the scan's requester and another
    Team Admin, a third Team Admin, and a super admin outside the team."""
    async with db_factory() as s:
        org = await make_organization(s)
        team = await make_team(s, organization=org)
        project = await make_project(s, team=team, git_url="https://example.invalid/r.git")
        people = {}
        for name in ("requester", "other_admin", "third_admin"):
            user = await make_user(s)
            await make_membership(s, user=user, team=team, role="group_admin")
            people[name] = user
        people["super_admin"] = await make_user(s, is_superuser=True)
        actors = {name: await principal_loaded_from_db(s, user=u) for name, u in people.items()}
        ids = (org.id, project.id)
    organization_id, project_id = ids
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        session.add(
            SecurityCheckJudgmentState(
                project_id=project_id,
                check_type="sca",
                initial_calc_completed_at=now,
                sca_verdict_cutover_at=now,
            )
        )
        session.add(
            ProjectSecurityCheckSetting(
                project_id=project_id,
                check_type="sca",
                baseline_source="self_scan",
                baseline_source_origin="pinned",
                baseline_source_reason="The portal scans it",
                baseline_source_changed_at=now,
            )
        )
        started = now - timedelta(days=30)
        table = SecurityFinding.__table__
        finding_id = session.execute(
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
                status="new",
                first_detected_at=started,
                sla_started_at=started,
                observed_by=["portal"],
                portal_last_seen_at=now,
            )
            .returning(table.c.id)
        ).scalar_one()
        session.commit()
    return Scene(organization_id, project_id, finding_id, actors)


def _user_scan(scene: Scene, requester: str | None, metadata: dict[str, Any]) -> uuid.UUID:
    with sync_session_scope() as session:
        scan = Scan(
            project_id=scene.project_id,
            kind="source",
            status="succeeded",
            progress_percent=100,
            requested_by_user_id=scene.actors[requester].id if requester else None,
            scan_metadata=metadata,
            completed_at=datetime.now(tz=UTC),
        )
        session.add(scan)
        session.commit()
        return scan.id


def _system_scan(scene: Scene, monkeypatch: pytest.MonkeyPatch) -> uuid.UUID:
    """A scan through the server's own path (the scheduled poller's), then
    finished as the pipeline finishes it."""
    from services import scan_service

    monkeypatch.setattr(scan_service, "enqueue_scan", lambda _scan: "task-2b11b")
    with sync_session_scope() as session:
        project = session.get(Project, scene.project_id)
        assert project is not None
        scan_id = scan_service.enqueue_system_triggered_scan_sync(
            session, project, metadata={"ref": "main", "trigger": "schedule"}
        )
        assert scan_id is not None
        session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="succeeded", completed_at=datetime.now(tz=UTC))
        )
        session.commit()
    return scan_id


def _scan(scene: Scene, starter: str, monkeypatch: pytest.MonkeyPatch) -> uuid.UUID:
    if starter == "user":
        return _user_scan(scene, "requester", {"ref": "main"})
    if starter == "system":
        return _system_scan(scene, monkeypatch)
    # Nobody pinned: the requester's account went before the run was
    # recorded. A person's metadata claiming the system started it is not
    # read (only the server's column is).
    assert starter == "unpinned"
    return _user_scan(scene, None, {"ref": "main", "started_by_system": True})


def _record_run(scan_id: uuid.UUID) -> uuid.UUID:
    """The self-scan link, committed, as the scan pipeline runs it."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        assert record_self_scan_run(session, scan)
        session.commit()
    with sync_session_scope() as session:
        return session.execute(
            select(SecurityCheckRun.id).where(SecurityCheckRun.scan_id == scan_id)
        ).scalar_one()


def _hold(scene: Scene, run_id: uuid.UUID) -> uuid.UUID:
    """An open drop hold of a portal unit, opened by ``run_id``, holding the
    pair's finding, as a judgment leaves it."""
    with sync_session_scope() as session:
        unit = SecurityCheckUnit(
            project_id=scene.project_id,
            check_type="sca",
            current_run_id=run_id,
            tool_family=PORTAL_TOOL_FAMILY,
            scan_target="source:",
        )
        session.add(unit)
        session.flush()
        hold = SecurityFindingHold(
            project_id=scene.project_id,
            check_type="sca",
            unit_id=unit.id,
            run_id=run_id,
            reason="drop",
            finding_count=1,
        )
        session.add(hold)
        session.flush()
        session.add(
            SecurityFindingTarget(
                finding_id=scene.finding_id,
                unit_id=unit.id,
                project_id=scene.project_id,
                check_type="sca",
                state="held",
                hold_reason="drop",
                hold_id=hold.id,
            )
        )
        session.commit()
        return hold.id


def _portal_hold(scene: Scene, starter: str, monkeypatch: pytest.MonkeyPatch) -> uuid.UUID:
    return _hold(scene, _record_run(_scan(scene, starter, monkeypatch)))


async def _release(
    db_factory: async_sessionmaker[Any], scene: Scene, actor: str, hold_id: uuid.UUID
) -> Any:
    from services.security_finding_hold_service import decide_holds

    async with db_factory() as s:
        [row] = await decide_holds(
            s,
            scene.actors[actor],
            scene.project_id,
            "sca",
            action="release",
            hold_ids=[hold_id],
            justification=JUSTIFICATION,
        )
    return row


def _committed(scene: Scene, hold_id: uuid.UUID) -> tuple[str, str | None]:
    """The hold's status and the finding's, read in a fresh session."""
    with sync_session_scope() as session:
        hold_status = session.execute(
            select(SecurityFindingHold.status).where(SecurityFindingHold.id == hold_id)
        ).scalar_one()
        finding_status = session.execute(
            select(SecurityFinding.status).where(SecurityFinding.id == scene.finding_id)
        ).scalar_one()
    return hold_status, finding_status


# ---------------------------------------------------------------------------
# The pin
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("starter", "expected"),
    [("user", "user"), ("system", "system"), ("unpinned", None)],
)
def test_the_self_scan_link_pins_who_started_the_scan(
    scene: Scene, monkeypatch: pytest.MonkeyPatch, starter: str, expected: str | None
) -> None:
    run_id = _record_run(_scan(scene, starter, monkeypatch))
    with sync_session_scope() as session:
        pinned = session.execute(
            select(SecurityCheckRun.scan_starter, SecurityCheckRun.scan_requester_id).where(
                SecurityCheckRun.id == run_id
            )
        ).one()
    requester = scene.actors["requester"].id if expected == "user" else None
    assert tuple(pinned) == (expected, requester)


def test_a_person_s_scan_request_never_marks_the_scan_as_the_system_s(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the server's own paths set the marker; a person's scan carries
    the column's default whatever its metadata says."""
    user_scan = _user_scan(scene, "requester", {"ref": "main", "started_by_system": True})
    system_scan = _system_scan(scene, monkeypatch)
    with sync_session_scope() as session:
        marked: dict[uuid.UUID, bool] = dict(
            session.execute(
                select(Scan.id, Scan.started_by_system).where(Scan.id.in_([user_scan, system_scan]))
            )
            .tuples()
            .all()
        )
    assert marked == {user_scan: False, system_scan: True}


def test_marking_a_run_recorded_before_the_pin_pins_it_once(scene: Scene) -> None:
    """A run recorded before 0113 has nothing pinned; the first marking with
    the portal unit pins the scan's requester, and the database then refuses
    any change of it."""
    from services.sca_portal_judgment import _mark_run

    scan_id = _user_scan(scene, "requester", {"ref": "main"})
    with sync_session_scope() as session:
        session.add(
            SecurityCheckRun(
                project_id=scene.project_id,
                check_type="sca",
                source="self_scan",
                scan_id=scan_id,
                processing_status="completed",
                baseline_eligible=False,
                baseline_ineligible_reasons=["self_scan"],
            )
        )
        session.commit()
    with sync_session_scope() as session:
        run = session.execute(
            select(SecurityCheckRun).where(SecurityCheckRun.scan_id == scan_id)
        ).scalar_one()
        assert run.scan_starter is None
        _mark_run(session, run, "source:")
        session.commit()
        run_id = run.id
    with sync_session_scope() as session:
        pinned = session.execute(
            select(SecurityCheckRun.scan_starter, SecurityCheckRun.scan_requester_id).where(
                SecurityCheckRun.id == run_id
            )
        ).one()
    assert tuple(pinned) == ("user", scene.actors["requester"].id)

    with sync_session_scope() as session, pytest.raises(IntegrityError) as caught:
        session.execute(
            update(SecurityCheckRun)
            .where(SecurityCheckRun.id == run_id)
            .values(scan_requester_id=scene.actors["other_admin"].id)
        )
    diag = caught.value.orig.diag  # type: ignore[union-attr]
    assert diag.constraint_name == "tr_security_check_runs_scan_starter_pinned"


# ---------------------------------------------------------------------------
# Who may release
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("starter", "actor", "expected"),
    [
        ("user", "requester", (403, "baseline_key_holder")),
        ("user", "other_admin", (200, None)),
        ("user", "super_admin", (200, None)),
        ("system", "other_admin", (200, None)),
        ("unpinned", "other_admin", (403, "designator_unknown")),
        ("unpinned", "super_admin", (200, None)),
    ],
)
async def test_who_may_release_a_portal_hold(
    scene: Scene,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    starter: str,
    actor: str,
    expected: tuple[int, str | None],
) -> None:
    hold_id = _portal_hold(scene, starter, monkeypatch)
    row = await _release(db_factory, scene, actor, hold_id)
    assert (row.status_code, row.error) == expected, row
    if expected[0] == 200:
        assert _committed(scene, hold_id) == ("released", "fixed")
    else:
        assert _committed(scene, hold_id) == ("open", "new")


@pytest.mark.parametrize("gone", ["scan_retained", "requester_anonymised"])
async def test_the_requester_stays_excluded_when_the_scan_side_is_gone(
    scene: Scene,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    gone: str,
) -> None:
    """Retention deletes the scan row (``runs.scan_id`` goes NULL); the
    requester's columns go NULL with the account. The pin on the run is
    what the release reads, so the requester is still refused."""
    scan_id = _scan(scene, "user", monkeypatch)
    run_id = _record_run(scan_id)
    hold_id = _hold(scene, run_id)
    with sync_session_scope() as session:
        if gone == "scan_retained":
            session.execute(delete(Scan).where(Scan.id == scan_id))
        else:
            session.execute(
                update(Scan).where(Scan.id == scan_id).values(requested_by_user_id=None)
            )
            session.execute(
                update(SecurityCheckRun)
                .where(SecurityCheckRun.id == run_id)
                .values(uploaded_by_user_id=None)
            )
        session.commit()
    with sync_session_scope() as session:
        scan_side = session.execute(
            select(SecurityCheckRun.scan_id, SecurityCheckRun.uploaded_by_user_id).where(
                SecurityCheckRun.id == run_id
            )
        ).one()
    # The change reached what it was meant to reach (hardening rule 8).
    if gone == "scan_retained":
        assert scan_side[0] is None
    else:
        assert scan_side[1] is None

    row = await _release(db_factory, scene, "requester", hold_id)
    assert (row.status_code, row.error) == (403, "baseline_key_holder"), row
    assert _committed(scene, hold_id) == ("open", "new")


@pytest.mark.parametrize(
    ("starter", "decider", "allowed"),
    [
        ("user", "requester", False),
        ("user", "third_admin", True),
        ("system", "third_admin", True),
        ("unpinned", "third_admin", False),
        ("unpinned", "super_admin", True),
    ],
)
async def test_the_two_person_decision_follows_the_same_rule(
    scene: Scene,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    starter: str,
    decider: str,
    allowed: bool,
) -> None:
    """With ``fixed`` given to two people the release is a request; the
    decider is checked by the same function as the direct release."""
    from services.finding_approval_service import (
        ApprovalKeyHolder,
        decide_approval,
        request_approval,
    )

    with sync_session_scope() as session:
        session.add(
            GatePolicy(
                organization_id=scene.organization_id,
                team_id=None,
                approval_required_statuses=["fixed"],
            )
        )
        session.commit()
    hold_id = _portal_hold(scene, starter, monkeypatch)
    direct = await _release(db_factory, scene, "other_admin", hold_id)
    assert (direct.status_code, direct.error) in {
        (409, "approval_required"),
        (403, "designator_unknown"),
    }
    async with db_factory() as s:
        view = await request_approval(
            s,
            scene.actors["other_admin"],
            kind="hold",
            subject_id=hold_id,
            target_status="fixed",
            justification=JUSTIFICATION,
        )
        approval_id = view.row.id
    async with db_factory() as s:
        if allowed:
            decided = await decide_approval(
                s, scene.actors[decider], approval_id=approval_id, approve=True, note="agreed"
            )
            assert decided.row.state == "approved"
        else:
            with pytest.raises(ApprovalKeyHolder):
                await decide_approval(
                    s, scene.actors[decider], approval_id=approval_id, approve=True, note="no"
                )
    assert _committed(scene, hold_id) == (("released", "fixed") if allowed else ("open", "new"))


@pytest.mark.parametrize("starter", ["user", "system", "unpinned"])
async def test_the_list_reads_the_designator_as_the_release_does(
    scene: Scene,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    starter: str,
) -> None:
    """``designator_known`` in the hold list and the release's reading are
    two expressions of one rule (hardening rule 2)."""
    from services.security_finding_hold_service import list_holds

    hold_id = _portal_hold(scene, starter, monkeypatch)
    async with db_factory() as s:
        page = await list_holds(
            s,
            scene.actors["other_admin"],
            scene.project_id,
            "sca",
            statuses=[],
            limit=10,
            cursor=None,
        )
    with sync_session_scope() as session:
        holders = holds.key_holders(session, [hold_id])[hold_id]
    [item] = [i for i in page.items if i.id == hold_id]
    assert item.designator_known == holders.designator_known == (starter != "unpinned")
