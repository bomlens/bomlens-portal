"""
Existence-hide × resource-state matrix — testing-standards rule: a security
assertion must be parametrized over the permission × state combination, and
the permission denial (404 existence-hide / 403) must ALWAYS fire before any
state-derived 409.

Why this file exists (validation campaign, 2026-06): recheck §4-1 found that
a non-member cancelling another team's FINISHED scan got the terminal 409
before the team gate's 404 — confirming the scan exists cross-team. We had a
"other team → 404" test and a "terminal → 409" test, but never their cross
product; the defect lived exactly at the intersection. This file pins the
ordering for every service surface where a cross-team caller could otherwise
reach a state-derived 409:

  - scan delete   × active scan        → ScanNotFound  (not ScanDeleteConflict)
  - project restore × active, archived, judgment lock held
                                       → ProjectNotFound (unknown id) /
                                          ProjectForbidden (not the 200 or the
                                          busy 503 a group admin gets)
  - scan schedule read, write, delete × project with and without a row of its
    own, role changed since sign-in, archived project
                                       → ScanScheduleScopeNotFound (stranger, unknown id) /
                                          ScanScheduleForbidden (viewer, developer)
                                          (not ScanScheduleProjectArchived, the row or the
                                          "none to delete" a group admin gets)
  - project address × stored git credential, no credential
                                       → ProjectForbidden (not the 422 a group
                                          admin gets)
  - scan trigger  × scan-in-progress   → ScanForbidden (not ScanInProgressConflict)
  - scan trigger with a commit × scan-in-progress (any pin, unit 4-06)
                                       → ScanForbidden (not ScanInProgressConflict)
  - sbom-ingest   × scan-in-progress   → ScanForbidden (not ScanInProgressConflict)
  - sbom-ingest   × archived project   → ScanForbidden (not ScanArchivedConflict)
  - vuln status   × stale if_match     → VulnerabilityNotFound (not VulnerabilityConflict)
  - vuln status   × approval required   → VulnerabilityNotFound (not
                                          VulnerabilityApprovalRequired)
  - transition request × already open   → ApprovalNotFound (not ApprovalAlreadyOpen)
  - transition decide  × decided        → ApprovalNotFound (not ApprovalAlreadyDecided)
  - admin password reset × every state it refuses, queue down
                                       → the 404 of an unknown user (not the 409,
                                          429 or 503); pinned over HTTP in
                                          admin/test_admin_password_reset_mail.py
  - source match settings and release × nothing registered, off, on, archived
                                       → 404 of an unknown project (stranger) / 403
                                          (viewer, developer), not the 409, 412 or
                                          422 a group admin gets; pinned over HTTP in
                                          test_source_match_settings_api.py
  - source match decisions, preview, confirmation and approval × computing,
    superseded, expired, ended, another registration, deleted ref, archived project, more
    decisions than can be read; and the three reads × no service, disabled, project off
                                       → 401 (API key) / 404 (stranger, unknown id) /
                                          403 (viewer; who asked for an approval or
                                          made its preview),
                                          not the 409, 412 or 422 a developer gets;
                                          pinned over HTTP in
                                          test_source_match_review_api.py
  - org verdict list   × outsider       → VerdictNotFound (not a readable list)
  - effective verdict  × outsider       → VerdictNotFound (not the project's answer)
  - key issuance × unowned service account → ServiceAccountNotFound (not
                                          ServiceAccountUnowned)
  - approval      × terminal state     → ApprovalNotFound (not ApprovalTerminalState /
                                          ApprovalInvalidTransition)
  - check policy write (group, organization, settings) × not set, request
    already open, change requests off
                                       → CheckPolicyNotFound / CheckPolicyForbidden /
                                          CheckPolicyNotSuperAdmin (not
                                          CheckPolicyNotSet / ChangeRequestAlreadyOpen /
                                          CheckPolicyRequestsDisabled)
  - gate policy put / delete, not applicable declaration, baseline key
    designate / revoke × request already open, change requests off
                                       → GatePolicyForbidden / CheckPolicyForbidden /
                                          ProjectNotVisible / RoleInsufficient (not
                                          ChangeRequestAlreadyOpen /
                                          CheckPolicyRequestsDisabled)
  - gate policy write outside ``off`` reaching a subgroup the caller views
    × stale If-Match        → CheckPolicyForbidden (not GatePolicyConflict)
  - gate policy write × stale If-Match / If-None-Match on a row
                                       → GatePolicyForbidden / GatePolicyScopeNotFound
                                          (not GatePolicyConflict)
  - sarif upload      × archived project, run_key reuse
                                       → UploadProjectNotFound /
                                          UploadRoleInsufficient (not
                                          UploadProjectArchived /
                                          UploadRunKeyConflict)
  - gate verdict write × archived project, busy commit, no free status name,
    evidence changed, write slots taken (unit 4-11)
                                       → project 404 / role 403 (not the 409s or
                                          the 429)
  - baseline key write × archived project, already designated, already revoked
                                       → ProjectNotVisible / RoleInsufficient (not
                                          DesignationProjectArchived /
                                          BaselineKeyAlreadyDesignated /
                                          DesignationAlreadyRevoked)
  - gate policy read  × team with no row, for a stranger
                                       → GatePolicyScopeNotFound (not the
                                          "not set" answer a member gets)
  - baseline source write × archived project, check with one source, no
                            portal scan for self_scan
                                       → ProjectNotVisible / RoleInsufficient (not
                                          BaselineSourceProjectArchived /
                                          BaselineSourceNotApplicable /
                                          BaselineSourceNoSelfScan)
  - security findings read × archived project, bad cursor, bad ref, missing
                             finding, missing run
                                       → ProjectNotVisible (not the 200, 422
                                          or the finding/run 404 a member gets)
  - approval request on a security finding, hold or exception
                      × subject closed, request already open
                                       → ApprovalNotFound (stranger) /
                                          ApprovalForbidden (developer, hold)
                                          (not ApprovalSubjectState /
                                          ApprovalAlreadyOpen)
  - approval decision on those subjects × decided, subject closed
                                       → ApprovalNotFound / ApprovalForbidden /
                                          ApprovalSelfDecision / ApprovalKeyHolder
                                          (not ApprovalAlreadyDecided /
                                          ApprovalSubjectState)
  - security finding writes (status, bulk, assignment, ticket)
                      × archived project, stale expected_status, no status,
                        request already open, two-person target in a batch
                                       → ProjectNotVisible (stranger) /
                                          RoleInsufficient (viewer)
                                          (not FindingsProjectArchived /
                                          FindingStatusChanged /
                                          FindingOutsideWorkflow /
                                          ApprovalAlreadyOpen /
                                          FindingApprovalRequired)
  - security finding status change, approval request, hold release
                      × gate whose uploads are the secondary source (2a-10)
                                       → ProjectNotVisible / ApprovalNotFound
                                          (stranger), RoleInsufficient (viewer)
                                          (not FindingSecondarySource /
                                          ApprovalSecondarySource / the
                                          per-hold ``secondary_source`` row)
  - hold release of a portal unit's hold × pair an upload judges (2b-11b)
                                       → ProjectNotVisible (stranger) /
                                          RoleInsufficient (developer) / the
                                          per-hold ``baseline_key_holder`` row
                                          (the scan's requester)
                                          (not the per-hold ``secondary_source``
                                          row another Team Admin gets)
  - hold release × the caller retired the scan target by hand (2a-10)
                                       → ProjectNotVisible (stranger) /
                                          RoleInsufficient (developer)
                                          (not the per-hold ``target_retirer``
                                          row)
  - hold release and dismissal, scan target retirement (2a-10)
                      × archived project, closed hold, retired target
                                       → ProjectNotVisible (stranger) /
                                          RoleInsufficient (developer)
                                          (not FindingsProjectArchived, the
                                          per-hold ``hold_closed`` row or
                                          UnitAlreadyRetired)
  - finding exception request (project, group rule)
                      × archived project, same scope already open,
                        one finding of a secondary-source gate
                                       → ProjectNotVisible / GroupNotVisible
                                          (stranger) / RoleInsufficient /
                                          GroupRoleInsufficient (viewer)
                                          (not FindingsProjectArchived /
                                          ExceptionAlreadyOpen /
                                          ExceptionSecondarySource)
  - VEX import on a cut-over pair (2b-08b) × archived project, judgment
    lock held
                                       → 404 (stranger) / 403 (developer)
                                          (not the archived 409 or the
                                          busy 503 a Team Admin gets)
  - SCA writes on a pair cut over to the findings layer (2b-08a): status,
    assignment, bulk, ticket check and the stage 2a status of a package
    finding × archived project, stale if_match, stale expected_status (the
    person's verdict), ticket changed during the check
                                       → VulnerabilityNotFound / FindingNotFound /
                                          ProjectNotVisible (stranger),
                                          VulnerabilityForbidden /
                                          FindingTransitionForbidden (a developer
                                          asking for suppressed), RoleInsufficient
                                          (viewer, stage 2a)
                                          (not VulnerabilityProjectArchived /
                                          VulnerabilityConflict /
                                          TicketProjectArchived / TicketChanged /
                                          FindingStatusChanged /
                                          FindingsProjectArchived)
  - finding exception revoke × archived project, not approved
                                       → ProjectNotVisible / GroupNotVisible /
                                          RoleInsufficient /
                                          ExceptionRevokeForbidden (a developer
                                          who did not ask) (not
                                          FindingsProjectArchived /
                                          ExceptionNotApproved)
  - two-person approvals of SCA findings on a cut-over pair (2b-08c):
    request × archived project, a request of the old kind still open on
    the finding; decision of an old-kind request × archived project;
    request on a package finding × an upload's row the portal judges
                                       → ApprovalNotFound (stranger) /
                                          ApprovalForbidden (viewer of the
                                          group, a developer deciding) /
                                          VulnerabilityForbidden (a developer
                                          asking for suppressed) /
                                          ApprovalSelfDecision (the asker)
                                          (not ApprovalSubjectState /
                                          ApprovalAlreadyOpen /
                                          ApprovalSecondarySource)
  - service project link (3-05) × project in another organization, project
    in another subtree, archived project, project already linked
                                       → ServiceNotFound (stranger, outsider)
                                          / ServiceProjectNotFound (a member
                                          who cannot read the project, or a
                                          project outside the owner group's
                                          tree, admin included) /
                                          ServiceForbidden (viewer, developer)
                                          (not ServiceConflict)
  - service project unlink (3-05) × link missing, link stale (project moved
    to another subtree or organization), link present
                                       → ServiceNotFound (stranger, outsider)
                                          / ServiceForbidden (viewer,
                                          developer, before the link lookup)
                                          / ServiceProjectNotFound (admin,
                                          for a missing or stale link)
  - finding tier per service (3-07) × service the reader cannot see, project
    moved to another subtree, project moved to another organization,
    archived project
                                       → ProjectNotVisible (stranger) /
                                          no service named (a reader of the
                                          project; the visible, current link
                                          is the control)
  - policy change request decision (4-03) × decided, expired, policy revision
    moved, kind without an applier
                                       → ChangeRequestNotFound (a group admin
                                          of another subtree or another
                                          organization) /
                                          ChangeRequestForbidden (viewer,
                                          developer) /
                                          ChangeRequestSelfDecision (the asker)
                                          (not ChangeRequestClosed /
                                          ChangeRequestExpired /
                                          ChangeRequestRevisionConflict /
                                          ChangeRequestApplyUnavailable)
  - build gate per-gate checks (4-09) × malformed commit, older scan,
    older scan of another commit, missing scan, malformed scan_id, overlong
    ref or release (FastAPI's validation 422, switch on only)
                                       → Project Not Found 404 (stranger, a
                                          key of another project) (not the
                                          422 or the scan 404 a member or the
                                          project's key gets)
  - deployment report (3-14) × archived project, service not linked,
    another project's scan, malformed body
                                       → Project Not Found 404 (outsider, a
                                          key of another project) /
                                          403 (viewer, a read-only key of the
                                          project) (not the 409 or 422 a
                                          developer or the project's key gets)
  - release diff × base or target failed, of another project, missing
                                       → ProjectForbidden (not the scan 404 a
                                          member gets)
  - policy change request cancel (4-03) × decided, expired
                                       → ChangeRequestNotFound (other subtree,
                                          other organization) /
                                          ChangeRequestNotRequester (a member
                                          who did not ask)
                                          (not ChangeRequestClosed /
                                          ChangeRequestExpired)

The two sbom-ingest rows pin the NEW 409 surfaces this feature introduces
(``POST /v1/projects/{id}/sbom-ingest``): the endpoint reuses
``prepare_scan_target`` + the partial-unique-index flush, so an active scan
(409 ScanInProgressConflict) and an archived project (409 ScanArchivedConflict)
are both state-derived 409s that MUST sit behind the ScanForbidden (403)
permission gate for a non-member — exactly the intersection the campaign found
unguarded for cancel.

scan cancel × terminal is covered where it was fixed:
``tests/unit/services/test_user_cancel_scan_service.py::
test_other_team_terminal_scan_is_404_not_409`` (#370).

Whether the permission denial renders as 404 (existence-hide) or 403 follows
each domain's existing contract — the property under test is "permission
beats state", not the specific 4xx.

Runs against real Postgres (the ordering lives in service code that loads
rows and locks them).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select as sa_select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import CurrentUser
from models import ComponentVersion, Team, Vulnerability, VulnerabilityFinding
from services.gate_policy_service import WritePrecondition
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_loaded_from_db,
)
from tests._verdicts import give_verdict

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.audit import install_audit_listeners
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    async with factory() as session:
        yield session
    await engine.dispose()


async def _outsider_and_resource_team(db_session: AsyncSession):
    """Seed two teams; return (outsider developer principal, owning team)."""
    org = await make_organization(db_session)
    owning_team = await make_team(db_session, organization=org)
    other_team = await make_team(db_session, organization=org)

    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=other_team, role="developer")
    actor = await principal_loaded_from_db(db_session, user=outsider)
    return actor, owning_team


# ---------------------------------------------------------------------------
# scan delete × active scan
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("active_status", ["queued", "running"])
async def test_delete_other_team_active_scan_is_404_not_409(
    db_session: AsyncSession, active_status: str
) -> None:
    """An ACTIVE scan would 409 (scan_active) for a member — an outsider must
    get the same 404 as for a missing scan, never that 409."""
    from services.scan_service import ScanNotFound, delete_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status=active_status)

    with pytest.raises(ScanNotFound):
        await delete_scan(db_session, scan_id=scan.id, actor=actor)


# ---------------------------------------------------------------------------
# scan trigger × scan already in progress
# ---------------------------------------------------------------------------


async def test_trigger_on_other_team_busy_project_is_permission_denial_not_409(
    db_session: AsyncSession,
) -> None:
    """A project with an active scan would 409 (ScanInProgressConflict) for a
    member triggering a duplicate — an outsider must hit the permission gate
    (403 per this domain's contract) before any in-progress probe."""
    from schemas.scan import ScanCreate
    from services.scan_service import ScanForbidden, trigger_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=project, status="running")

    with pytest.raises(ScanForbidden):
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source"),
            actor=actor,
        )


@pytest.mark.parametrize("active_status", ["queued", "running"])
async def test_outsider_never_learns_the_active_scan_id(
    db_session: AsyncSession, active_status: str
) -> None:
    """The 409's ``active_scan_id`` must not reach a non-member.

    That extension exists so a CI client can attach to the scan already holding
    its ref. It is a real scan id, so the permission gate has to fire first —
    otherwise a 409 would hand an outsider both the project's existence and a
    live id from it. This is the same intersection recheck §4-1 found unguarded
    for cancel, re-pinned for the field this feature adds.
    """
    from schemas.scan import ScanCreate
    from services.scan_service import ScanForbidden, ScanInProgressConflict, trigger_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=project, status=active_status)

    with pytest.raises(ScanForbidden) as raised:
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source"),
            actor=actor,
        )

    # Belt and braces: the denial carries no extensions at all, so no future
    # edit can leak the id by widening what ScanForbidden reports.
    assert not isinstance(raised.value, ScanInProgressConflict)
    assert getattr(raised.value, "extensions", {}) == {}


@pytest.mark.parametrize("active_sha", [None, "a" * 40, "b" * 40])
async def test_outsider_with_a_commit_never_learns_what_the_active_scan_pins(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    active_sha: str | None,
) -> None:
    """Unit 4-06 adds a 409 state (``active_scan_commit_differs``) that says
    whether the busy scan pins the caller's commit. Comparing commits is a
    peek at the project's state, so the permission denial fires first
    whatever the active scan pins: never the 409 with or without the id."""
    from schemas.scan import ScanCreate
    from services.scan_service import ScanForbidden, ScanInProgressConflict, trigger_scan

    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status="running")
    scan.requested_sha = active_sha
    await db_session.commit()

    with pytest.raises(ScanForbidden) as raised:
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source", commit_sha="a" * 40),
            actor=actor,
        )
    assert not isinstance(raised.value, ScanInProgressConflict)
    assert getattr(raised.value, "extensions", {}) == {}


# ---------------------------------------------------------------------------
# scan trigger × team-at-capacity (NEW 429 state surface, S7)
#
# S7 (concurrency-scaling-plan-2026-08-22.md §3.2/§4) adds an
# ``estimated_wait_seconds`` field to the 429 ``ConcurrentScanLimitExceeded``
# body. Hardening rule 1: a new state surface must have its own row in this
# matrix. ``prepare_scan_target`` runs the team-access check (403) BEFORE the
# concurrency-cap check (429) - see its own docstring's "Guard order" list -
# so an outsider triggering a scan against a team that is AT its cap must
# still get the existing permission denial, never a peek at the team's
# capacity state via a 429.
# ---------------------------------------------------------------------------


async def test_trigger_on_other_team_at_capacity_is_permission_denial_not_429(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A team at its concurrency cap would 429 (ConcurrentScanLimitExceeded)
    for a member - an outsider must hit the permission gate (403) first, on a
    project with no active scan at all (so ScanInProgressConflict cannot be
    what fires instead)."""
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "1")

    from schemas.scan import ScanCreate
    from services.scan_service import ConcurrentScanLimitExceeded, ScanForbidden, trigger_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    # Puts the OWNING team at its cap via a different project - the outsider's
    # target project below has no scan of its own, so only the team-wide cap
    # (not the per-project active-scan index) could produce a 429 here.
    capacity_holder = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=capacity_holder, status="running")
    project = await make_project(db_session, team=owning_team)

    with pytest.raises(ScanForbidden) as raised:
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source"),
            actor=actor,
        )

    assert not isinstance(raised.value, ConcurrentScanLimitExceeded)
    # Same belt-and-braces as the in-progress case above: the denial must not
    # carry the new field (or any extension) that would confirm the team is
    # at capacity.
    assert getattr(raised.value, "extensions", {}) == {}
    assert not hasattr(raised.value, "estimated_wait_seconds")


# ---------------------------------------------------------------------------
# sbom-ingest × scan already in progress / archived  (NEW 409 surfaces)
#
# POST /v1/projects/{id}/sbom-ingest reuses prepare_scan_target + the
# partial-unique-index flush, so it introduces TWO new state-derived 409
# surfaces (active-scan conflict, archived project). Both must sit behind the
# permission gate: a non-member uploading to a busy/archived project must hit
# ScanForbidden (403, this domain's contract — NOT existence-hiding 404, mirror
# of scan-trigger) BEFORE any 409 that would confirm the project + its state.
#
# The guard order is verified at the SERVICE layer: prepare_scan_target raises
# ScanForbidden before ingest_sbom ever reads the upload body, so we can pass a
# throwaway (never-read) UploadFile.
# ---------------------------------------------------------------------------


def _throwaway_upload() -> object:
    """A minimal CycloneDX UploadFile that the permission gate rejects BEFORE
    the body is ever read (prepare_scan_target runs first)."""
    import io

    from starlette.datastructures import Headers, UploadFile

    return UploadFile(
        file=io.BytesIO(b'{"bomFormat":"CycloneDX","specVersion":"1.5"}'),
        filename="bom.cdx.json",
        headers=Headers({"content-type": "application/json"}),
    )


@pytest.mark.parametrize("active_status", ["queued", "running"])
async def test_sbom_ingest_other_team_busy_project_is_permission_denial_not_409(
    db_session: AsyncSession, active_status: str
) -> None:
    """An active scan would 409 (ScanInProgressConflict) for a member ingesting
    a duplicate — an outsider must hit ScanForbidden (403) before any
    in-progress probe."""
    from services.sbom_ingest_service import ingest_sbom
    from services.scan_service import ScanForbidden

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=project, status=active_status)

    with pytest.raises(ScanForbidden):
        await ingest_sbom(
            db_session,
            project_id=project.id,
            upload=_throwaway_upload(),  # type: ignore[arg-type]
            actor=actor,
        )


async def test_sbom_ingest_other_team_archived_project_is_permission_denial_not_409(
    db_session: AsyncSession,
) -> None:
    """An archived project would 409 (ScanArchivedConflict) for a member — an
    outsider must hit ScanForbidden (403) before the archived-state check."""
    from datetime import UTC, datetime

    from services.sbom_ingest_service import ingest_sbom
    from services.scan_service import ScanForbidden

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    project.archived_at = datetime.now(tz=UTC)
    await db_session.commit()

    with pytest.raises(ScanForbidden):
        await ingest_sbom(
            db_session,
            project_id=project.id,
            upload=_throwaway_upload(),  # type: ignore[arg-type]
            actor=actor,
        )


# ---------------------------------------------------------------------------
# vulnerability status × stale if_match
# ---------------------------------------------------------------------------


async def test_vuln_status_other_team_stale_ifmatch_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """A stale if_match would 409 (VulnerabilityConflict) for a member — an
    outsider must get the existence-hiding 404 before the if_match compare."""
    from datetime import UTC, datetime

    from models import Component, ComponentVersion, Vulnerability, VulnerabilityFinding
    from services.vulnerability_service import (
        VulnerabilityNotFound,
        update_vulnerability_status,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status="succeeded")

    suffix = uuid.uuid4().hex[:10]
    component = Component(
        purl=f"pkg:npm/matrix-{suffix}", name=f"matrix-{suffix}", package_type="npm"
    )
    db_session.add(component)
    await db_session.flush()
    cv = ComponentVersion(
        component_id=component.id,
        version="1.0.0",
        purl_with_version=f"pkg:npm/matrix-{suffix}@1.0.0",
    )
    db_session.add(cv)
    await db_session.flush()
    # The whole suffix, not the first four characters. `external_id` carries a
    # global unique constraint, and four hex digits is a space of 65,536 — the
    # birthday bound puts a collision past even odds a few hundred rows into a
    # shared test database. It failed exactly that way on 2026-08-02, on a
    # commit that touched nothing near this file. Every other integration test
    # that mints a CVE id uses the full suffix; this line was the outlier.
    vuln = Vulnerability(external_id=f"CVE-2026-{suffix.upper()}", source="trivy", severity="high")
    db_session.add(vuln)
    await db_session.flush()
    finding = VulnerabilityFinding(
        scan_id=scan.id,
        component_version_id=cv.id,
        vulnerability_id=vuln.id,
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    stale_snapshot = datetime(2000, 1, 1, tzinfo=UTC)  # guaranteed mismatch
    with pytest.raises(VulnerabilityNotFound):
        await update_vulnerability_status(
            db_session,
            finding_id=finding.id,
            actor=actor,
            target_status="analyzing",
            if_match=stale_snapshot,
        )


# ---------------------------------------------------------------------------
# approval transition × terminal state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("terminal_status", ["approved", "rejected"])
async def test_approval_transition_other_team_terminal_is_404_not_409(
    db_session: AsyncSession, terminal_status: str
) -> None:
    """A terminal approval would 409 for a member — an outsider must get the
    existence-hiding 404 before the terminal/transition checks."""
    from models import Component
    from models.component_approval import ComponentApproval
    from services.component_approval_service import (
        ApprovalNotFound,
        transition_approval,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)

    suffix = uuid.uuid4().hex[:10]
    component = Component(purl=f"pkg:npm/appr-{suffix}", name=f"appr-{suffix}", package_type="npm")
    db_session.add(component)
    await db_session.flush()
    from datetime import UTC, datetime

    approval = ComponentApproval(
        component_id=component.id,
        project_id=project.id,
        team_id=owning_team.id,
        status=terminal_status,
        decided_at=datetime.now(UTC),
    )
    db_session.add(approval)
    await db_session.commit()
    await db_session.refresh(approval)

    with pytest.raises(ApprovalNotFound):
        await transition_approval(
            db_session,
            actor,
            approval.id,
            action="approve",
            decision_note=None,
            if_match=approval.version,
        )


# ---------------------------------------------------------------------------
# transition approvals × the four 409s the two-person control introduces
# ---------------------------------------------------------------------------


async def _gated_finding(
    db_session: AsyncSession, *, statuses: list[str]
) -> tuple[CurrentUser, Team, VulnerabilityFinding]:
    """An outsider, plus a finding in a team whose policy gates ``statuses``."""
    from models import Component, ComponentVersion, GatePolicy, Vulnerability

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status="succeeded")
    db_session.add(
        GatePolicy(
            organization_id=owning_team.organization_id,
            team_id=None,
            approval_required_statuses=statuses,
        )
    )

    suffix = uuid.uuid4().hex[:10]
    component = Component(purl=f"pkg:npm/gate-{suffix}", name=f"gate-{suffix}", package_type="npm")
    db_session.add(component)
    await db_session.flush()
    cv = ComponentVersion(
        component_id=component.id,
        version="1.0.0",
        purl_with_version=f"pkg:npm/gate-{suffix}@1.0.0",
    )
    db_session.add(cv)
    await db_session.flush()
    vuln = Vulnerability(external_id=f"CVE-2026-{suffix.upper()}", source="trivy", severity="high")
    db_session.add(vuln)
    await db_session.flush()
    finding = VulnerabilityFinding(
        scan_id=scan.id,
        component_version_id=cv.id,
        vulnerability_id=vuln.id,
    )
    db_session.add(finding)
    await db_session.commit()
    await give_verdict(db_session, finding, status="analyzing")
    await db_session.refresh(finding)
    return actor, owning_team, finding


async def test_vuln_status_other_team_gated_status_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """A member would get the approval-required 409. An outsider must not.

    The 409 says the organization gates this status, which is a fact about a
    team the caller does not belong to.
    """
    from services.vulnerability_service import (
        VulnerabilityNotFound,
        update_vulnerability_status,
    )

    actor, _team, finding = await _gated_finding(db_session, statuses=["suppressed"])

    with pytest.raises(VulnerabilityNotFound):
        await update_vulnerability_status(
            db_session,
            finding_id=finding.id,
            actor=actor,
            target_status="suppressed",
            justification="accepted for this release",
        )


async def test_request_transition_other_team_ungated_status_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """The not-required 409 would tell an outsider what the policy does not gate."""
    from services.transition_approval_service import (
        ApprovalNotFound,
        request_transition,
    )

    actor, _team, finding = await _gated_finding(db_session, statuses=["not_affected"])

    with pytest.raises(ApprovalNotFound):
        await request_transition(
            db_session,
            actor,
            finding_id=finding.id,
            target_status="suppressed",
            justification="accepted for this release",
        )


async def test_request_transition_other_team_already_open_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """The already-open 409 would confirm somebody else is working on it."""
    from services.transition_approval_service import (
        ApprovalNotFound,
        open_request,
        request_transition,
    )
    from tests._helpers import principal_for

    actor, team, finding = await _gated_finding(db_session, statuses=["suppressed"])
    insider = await make_user(db_session)
    await open_request(
        db_session,
        principal_for(insider, team_ids=[team.id], role="group_admin"),
        security_finding_id=finding.security_finding_id,
        team_id=team.id,
        target_status="suppressed",
        justification="accepted for this release",
        caller_subject=f"finding {finding.id}",
    )

    with pytest.raises(ApprovalNotFound):
        await request_transition(
            db_session,
            actor,
            finding_id=finding.id,
            target_status="suppressed",
            justification="accepted for this release",
        )


@pytest.mark.parametrize("decided_state", ["approved", "rejected"])
async def test_decide_other_team_decided_request_is_404_not_409(
    db_session: AsyncSession, decided_state: str
) -> None:
    """The already-decided 409 would confirm the request exists at all."""
    from services.finding_approval_service import decide_approval
    from services.transition_approval_service import ApprovalNotFound, open_request
    from tests._helpers import principal_for

    actor, team, finding = await _gated_finding(db_session, statuses=["suppressed"])
    insider = await make_user(db_session)
    # A request on an SCA finding is stored on its identity row (stage 2b-17)
    # and decided through the finding approvals' path.
    row = await open_request(
        db_session,
        principal_for(insider, team_ids=[team.id], role="group_admin"),
        security_finding_id=finding.security_finding_id,
        team_id=team.id,
        target_status="suppressed",
        justification="accepted for this release",
        caller_subject=f"finding {finding.id}",
    )
    row.state = decided_state
    await db_session.commit()

    with pytest.raises(ApprovalNotFound):
        await decide_approval(
            db_session,
            actor,
            approval_id=row.id,
            approve=True,
            note=None,
        )


# ---------------------------------------------------------------------------
# organization verdicts × an outsider reaching across an organization
# ---------------------------------------------------------------------------


async def test_listing_another_organizations_verdicts_is_404(
    db_session: AsyncSession,
) -> None:
    """Both endpoints take an id from the URL, which is the shape that leaks.

    404 rather than 403 for the same reason as everywhere else here: whether
    an organization exists is not something an outsider gets to probe for by
    reading status codes.

    A separate organization on purpose. ``_outsider_and_resource_team`` puts
    its two teams in one organization, and that caller is a legitimate reader
    here: rulings are organization-wide, so anybody inside may see them. The
    boundary this pins is the organization, not the team.
    """
    from services.organization_verdict_service import VerdictNotFound, list_verdicts

    their_org = await make_organization(db_session)
    my_org = await make_organization(db_session)
    my_team = await make_team(db_session, organization=my_org)
    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=my_team, role="developer")
    actor = await principal_loaded_from_db(db_session, user=outsider)

    with pytest.raises(VerdictNotFound):
        await list_verdicts(db_session, actor, organization_id=their_org.id)


async def test_reading_another_projects_effective_verdict_is_404(
    db_session: AsyncSession,
) -> None:
    """An inherited answer is still the other team's business."""
    from models import Component
    from services.organization_verdict_service import (
        VerdictNotFound,
        resolve_for_project,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    suffix = uuid.uuid4().hex[:10]
    component = Component(purl=f"pkg:npm/hide-{suffix}", name=f"hide-{suffix}", package_type="npm")
    db_session.add(component)
    await db_session.commit()
    await db_session.refresh(component)

    with pytest.raises(VerdictNotFound):
        await resolve_for_project(
            db_session,
            project_id=project.id,
            component_id=component.id,
            actor=actor,
        )


# ---------------------------------------------------------------------------
# service account × unowned, for somebody who cannot see it
# ---------------------------------------------------------------------------


async def test_an_outsider_asking_about_an_unowned_account_gets_404(
    db_session: AsyncSession,
) -> None:
    """The 409 says an account exists and is unattended.

    That is a useful sentence for the team that owns it and a disclosure to
    anybody else: it confirms the id is real and that nobody is watching it.
    The permission answer has to come first.
    """
    from services.service_account_service import (
        ServiceAccountNotFound,
        assert_may_issue_for,
        create_service_account,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    owner = await make_user(db_session)
    await make_membership(db_session, user=owner, team=owning_team, role="group_admin")
    owner_principal = await principal_loaded_from_db(db_session, user=owner)
    account = await create_service_account(
        db_session,
        owner_principal,
        team_id=owning_team.id,
        slug=f"ci-{uuid.uuid4().hex[:8]}",
        display_name="Nightly build",
    )
    # Unowned, which is the state that produces the 409 for an insider.
    account.managed_by_user_id = None
    await db_session.commit()

    with pytest.raises(ServiceAccountNotFound):
        await assert_may_issue_for(db_session, actor, account.id)


# ---------------------------------------------------------------------------
# gate policy write × stale precondition
# ---------------------------------------------------------------------------

_GATE_STATES = ("stale_if_match", "create_only_on_existing_row", "if_match_on_no_row")


async def _gate_policy_scene(
    db_session: AsyncSession, *, caller: str, state: str
) -> tuple[CurrentUser, uuid.UUID, WritePrecondition]:
    """A team, its policy row in ``state``, and a caller of kind ``caller``.

    Returns the caller, the team id to write, and the precondition that would
    be refused with 409 for the team's own administrator.
    """
    from schemas.gate_policy import GatePolicyUpsertIn
    from services.gate_policy_service import WritePrecondition, upsert_team_policy

    org = await make_organization(db_session)
    owning_team = await make_team(db_session, organization=org)
    other_team = await make_team(db_session, organization=org)
    admin_user = await make_user(db_session)
    await make_membership(db_session, user=admin_user, team=owning_team, role="group_admin")
    admin = await principal_loaded_from_db(db_session, user=admin_user)

    if state != "if_match_on_no_row":
        await upsert_team_policy(
            db_session,
            admin,
            team_id=owning_team.id,
            payload=GatePolicyUpsertIn(epss_threshold=0.5),
        )

    precondition = (
        WritePrecondition(if_none_match_any=True)
        if state == "create_only_on_existing_row"
        else WritePrecondition(if_match=("0",))
    )

    if caller == "team_admin":
        return admin, owning_team.id, precondition
    if caller == "unknown_team":
        return admin, uuid.uuid4(), precondition
    user = await make_user(db_session)
    if caller == "viewer_member":
        await make_membership(db_session, user=user, team=owning_team, role="viewer")
    elif caller == "other_team_admin":
        await make_membership(db_session, user=user, team=other_team, role="group_admin")
    else:
        await make_membership(db_session, user=user, team=other_team, role="developer")
    return await principal_loaded_from_db(db_session, user=user), owning_team.id, precondition


@pytest.mark.parametrize("state", _GATE_STATES)
@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        ("outsider_developer", "GatePolicyForbidden"),
        ("other_team_admin", "GatePolicyForbidden"),
        ("viewer_member", "GatePolicyForbidden"),
        ("unknown_team", "GatePolicyScopeNotFound"),
        # The control: for the team's own administrator the same state IS the
        # 409. Without it every row above could pass because the state never
        # produced a conflict at all.
        ("team_admin", "GatePolicyConflict"),
    ],
)
async def test_gate_policy_write_answers_permission_before_the_precondition(
    db_session: AsyncSession, caller: str, expected: str, state: str
) -> None:
    """A refused precondition says the row exists (or not) and has moved on.

    That is the owner's business. A caller who may not write must get the same
    answer whatever tag it sent, or the 409 becomes a way to learn whether a
    team has a policy and when it last changed.
    """
    from schemas.gate_policy import GatePolicyUpsertIn
    from services import gate_policy_service

    actor, team_id, precondition = await _gate_policy_scene(db_session, caller=caller, state=state)

    with pytest.raises(gate_policy_service.GatePolicyError) as raised:
        await gate_policy_service.upsert_team_policy(
            db_session,
            actor,
            team_id=team_id,
            payload=GatePolicyUpsertIn(epss_threshold=0.9),
            precondition=precondition,
        )
    assert type(raised.value).__name__ == expected


async def test_gate_policy_org_write_answers_permission_before_the_precondition(
    db_session: AsyncSession,
) -> None:
    """The organization default: only a super admin, whatever the tag says."""
    from schemas.gate_policy import GatePolicyUpsertIn
    from services.gate_policy_service import (
        GatePolicyForbidden,
        WritePrecondition,
        upsert_org_policy,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)

    with pytest.raises(GatePolicyForbidden):
        await upsert_org_policy(
            db_session,
            actor,
            organization_id=owning_team.organization_id,
            payload=GatePolicyUpsertIn(epss_threshold=0.9),
            precondition=WritePrecondition(if_match=("0",)),
        )


@pytest.mark.parametrize("caller", ["outsider_developer", "unknown_team"])
async def test_gate_policy_read_of_a_rowless_team_hides_the_team_first(
    db_session: AsyncSession, caller: str
) -> None:
    """ "No row yet" is a fact about a team, so only somebody who sees it hears it.

    The router turns ``None`` into the not-set problem type and a scope miss
    into the plain 404. A stranger has to reach the second, or the distinct
    type confirms the team exists.
    """
    from services.gate_policy_service import GatePolicyScopeNotFound, get_team_policy

    actor, team_id, _ = await _gate_policy_scene(
        db_session, caller=caller, state="if_match_on_no_row"
    )

    with pytest.raises(GatePolicyScopeNotFound):
        await get_team_policy(db_session, actor, team_id=team_id)


async def test_gate_policy_read_of_a_rowless_team_is_none_for_a_member(
    db_session: AsyncSession,
) -> None:
    """The control for the test above: a member does get the "no row" answer."""
    from services.gate_policy_service import get_team_policy

    actor, team_id, _ = await _gate_policy_scene(
        db_session, caller="viewer_member", state="if_match_on_no_row"
    )

    assert await get_team_policy(db_session, actor, team_id=team_id) is None


# ---------------------------------------------------------------------------
# SARIF upload x archived project / run_key reuse (security_check, P1-3a)
#
# Two 409 surfaces: security-check-project-archived and
# security-check-run-key-conflict. The ordering lives in the route handler
# (authorize, then read the body, then authorize again, then state), so the
# unregistered router is mounted on a test app. The second authorization is
# the one next to the 409s, so two cases lose access while the body arrives.
# The full actor list is in tests/integration/test_security_check_upload.py.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["archived", "run-key-conflict"])
@pytest.mark.parametrize(
    ("actor_kind", "when", "status"),
    [
        ("outsider", "before", 404),
        ("viewer", "before", 403),
        ("member-removed", "during-body", 404),
        ("member-demoted", "during-body", 403),
        ("member", "before", 409),
    ],
)
async def test_sarif_upload_permission_beats_both_409s(
    db_session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    actor_kind: str,
    when: str,
    status: int,
) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import delete, update

    from models import Membership, Project
    from tests._security_check_upload import (
        SARIF,
        BodyProbe,
        build_body,
        jwt_for,
        post_upload,
        seed_run,
        upload_client,
    )

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    caller = await make_user(db_session)
    where, role = {
        "outsider": (elsewhere, "group_admin"),
        "viewer": (team, "viewer"),
    }.get(actor_kind, (team, "developer"))
    await make_membership(db_session, user=caller, team=where, role=role)
    project_id, caller_id = project.id, caller.id
    caller_token = jwt_for(caller)
    fields = {"check_type": "sast", "run_key": "k"}
    # A run_key belongs to its uploader: the stored run is the caller's own,
    # from when (for some of these actors) they could still upload.
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    await seed_run(factory, project_id=project_id, principal=caller_id, run_key="k")
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(tz=UTC))
        )
        await db_session.commit()

    async with upload_client() as (client, _app):

        async def lose_access() -> None:
            mine = Membership.user_id == caller_id
            if actor_kind == "member-removed":
                await db_session.execute(delete(Membership).where(mine))
            else:
                await db_session.execute(update(Membership).where(mine).values(role="viewer"))
            await db_session.commit()

        probe = BodyProbe(
            build_body(fields, SARIF.replace(b'"t"', b'"u"')),
            on_start=lose_access if when == "during-body" else None,
        )
        response = await post_upload(client, project_id, caller_token, probe)

    assert probe.errors == []
    assert response.status_code == status, response.text
    if status == 409:
        slug = "project-archived" if state == "archived" else "run-key-conflict"
        assert response.json()["type"].endswith(slug)
    else:
        assert "run_id" not in response.json()
        assert "archived" not in response.text
        assert "run-key" not in response.text


@pytest.mark.parametrize("actor_kind", ["outsider", "developer"])
@pytest.mark.parametrize(
    "surface", ["designate-archived", "designate-again", "replace-revoked", "revoke-revoked"]
)
async def test_baseline_key_conflicts_stay_behind_the_permission_gate(
    db_session: AsyncSession, actor_kind: str, surface: str
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router
    from tests._security_check_upload import build_app, designate, issue_key, jwt_for

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    admin = await make_user(db_session)
    await make_membership(db_session, user=admin, team=team, role="group_admin")
    caller = await make_user(db_session)
    # Both callers pass the route's floor role (group_admin somewhere), so the
    # per-project check is what answers them.
    await make_membership(db_session, user=caller, team=elsewhere, role="group_admin")
    if actor_kind == "developer":
        await make_membership(db_session, user=caller, team=team, role="developer")
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    key_id, _ = await issue_key(factory, issuer=admin, project_id=project.id)
    designation_id = await designate(
        factory,
        project_id=project.id,
        api_key_id=key_id,
        revoked=surface in ("replace-revoked", "revoke-revoked"),
    )
    if surface == "designate-archived":
        project.archived_at = datetime.now(tz=UTC)
        await db_session.commit()
    url = f"/v1/projects/{project.id}/security-checks/sast/baseline-keys"
    body = {
        "api_key_id": str(key_id),
        "declared_default_branch": True,
        "declared_full_scope": True,
        "declared_unfiltered": True,
        "replaces": str(designation_id) if surface == "replace-revoked" else None,
    }

    app = build_app()
    app.include_router(router)
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who in (caller, admin):
            headers = {"authorization": f"Bearer {jwt_for(who)}"}
            if surface == "revoke-revoked":
                response = await client.post(
                    f"{url}/{designation_id}/revoke", json={"reason": "x"}, headers=headers
                )
            else:
                response = await client.post(url, json=body, headers=headers)
            answers[who.id] = response.status_code
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert answers[caller.id] == (403 if actor_kind == "developer" else 404)
    # The state really is a conflict for someone allowed to act.
    assert answers[admin.id] == 409


@pytest.mark.parametrize("actor_kind", ["outsider", "developer"])
async def test_declaration_on_an_archived_project_stays_behind_the_permission_gate(
    db_session: AsyncSession, actor_kind: str
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router
    from tests._security_check_upload import build_app, jwt_for

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    admin = await make_user(db_session)
    await make_membership(db_session, user=admin, team=team, role="group_admin")
    caller = await make_user(db_session)
    await make_membership(db_session, user=caller, team=elsewhere, role="group_admin")
    if actor_kind == "developer":
        await make_membership(db_session, user=caller, team=team, role="developer")
    project.archived_at = datetime.now(tz=UTC)
    await db_session.commit()

    app = build_app()
    app.include_router(router)
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who in (caller, admin):
            response = await client.put(
                f"/v1/projects/{project.id}/security-checks/iac/settings",
                json={"not_applicable": True, "reason": "x"},
                headers={"authorization": f"Bearer {jwt_for(who)}"},
            )
            answers[who.id] = response.status_code
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert answers[caller.id] == (403 if actor_kind == "developer" else 404)
    assert answers[admin.id] == 409


# ---------------------------------------------------------------------------
# Baseline source setting (stage 2a, unit 2a-13)
#
# The archived project (409), the check with one source (422) and the portal
# scan that never ran (422) are state and resource answers; all stay behind
# the hidden project's 404 and the role's 403. The full actor list is in
# tests/integration/test_security_check_baseline_source.py.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("actor_kind", ["outsider", "developer"])
@pytest.mark.parametrize(
    ("probe", "admin_status"), [("archived", 409), ("one-source", 422), ("no-self-scan", 422)]
)
async def test_baseline_source_change_stays_behind_the_permission_gate(
    db_session: AsyncSession, actor_kind: str, probe: str, admin_status: int
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router
    from tests._security_check_upload import build_app, jwt_for

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    admin = await make_user(db_session)
    await make_membership(db_session, user=admin, team=team, role="group_admin")
    caller = await make_user(db_session)
    await make_membership(db_session, user=caller, team=elsewhere, role="group_admin")
    if actor_kind == "developer":
        await make_membership(db_session, user=caller, team=team, role="developer")
    if probe == "archived":
        project.archived_at = datetime.now(tz=UTC)
    await db_session.commit()
    gate = "sast" if probe == "one-source" else "sca"
    source = "self_scan" if probe == "no-self-scan" else "sarif_upload"

    app = build_app()
    app.include_router(router)
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who in (caller, admin):
            response = await client.put(
                f"/v1/projects/{project.id}/security-checks/{gate}/baseline-source",
                json={"baseline_source": source, "reason": "x"},
                headers={"authorization": f"Bearer {jwt_for(who)}"},
            )
            answers[who.id] = response.status_code
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert answers[caller.id] == (403 if actor_kind == "developer" else 404)
    # The state really answers differently for someone allowed to act.
    assert answers[admin.id] == admin_status


# ---------------------------------------------------------------------------
# Security findings read (stage 2a, unit 2a-08)
#
# No 409 here, but the same question: a request that probes a state (an
# archived project, a cursor or ref the service rejects, a finding or run id)
# must get the hidden project's 404 from an outsider, not the answer a member
# gets. The full actor list is in tests/integration/test_security_findings_read_api.py.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("probe", "member_status"),
    [
        ("archived", 200),
        ("bad-cursor", 422),
        ("bad-ref", 422),
        ("missing-finding", 404),
        ("missing-run", 404),
    ],
)
async def test_security_findings_read_hides_the_project_before_any_state(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    probe: str,
    member_status: int,
) -> None:
    from httpx import ASGITransport, AsyncClient

    from api.v1.security_findings import router
    from tests._security_check_upload import build_app, jwt_for

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team, archived=probe == "archived")
    member = await make_user(db_session)
    await make_membership(db_session, user=member, team=team, role="viewer")
    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=elsewhere, role="group_admin")
    base = f"/v1/projects/{project.id}"
    url, params = {
        "archived": (f"{base}/findings", None),
        "bad-cursor": (f"{base}/findings", {"cursor": "bm9wZQ"}),
        "bad-ref": (f"{base}/findings", {"ref": "../x"}),
        "missing-finding": (f"{base}/findings/{uuid.uuid4()}", None),
        "missing-run": (f"{base}/security-checks/runs/{uuid.uuid4()}/finding-changes", None),
    }[probe]

    app = build_app()
    app.include_router(router)
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who in (outsider, member):
            response = await client.get(
                url, params=params, headers={"authorization": f"Bearer {jwt_for(who)}"}
            )
            answers[who.id] = response
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert answers[outsider.id].status_code == 404
    assert answers[outsider.id].json()["title"] == "Project Not Found"
    # The state really answers differently for someone who may read.
    assert answers[member.id].status_code == member_status, answers[member.id].text
    if member_status == 404:
        assert answers[member.id].json()["title"] != "Project Not Found"


# ---------------------------------------------------------------------------
# build gate per-gate checks (4-09): a stranger or another project's key gets
# the hidden project's 404 before the malformed-commit or unselectable-scan
# 422 and the missing-scan 404 a member gets.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("probe", "member_status", "member_title"),
    [
        ("bad-commit", 422, "Invalid Commit"),
        ("older-scan", 422, "Scan Not Selectable"),
        ("older-scan-other-commit", 422, "Scan Not Selectable"),
        ("missing-scan", 404, "Scan Snapshot Not Found"),
        ("bad-commit-missing-scan", 422, "Invalid Commit"),
        ("malformed-scan", 422, "Validation Error"),
        ("long-ref", 422, "Validation Error"),
        ("long-release", 422, "Validation Error"),
    ],
)
async def test_gate_checks_hide_the_project_before_any_state(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    probe: str,
    member_status: int,
    member_title: str,
) -> None:
    from datetime import UTC, datetime, timedelta

    from httpx import ASGITransport, AsyncClient

    from api.v1.policy_gate import router
    from tests._security_check_upload import build_app, issue_key, jwt_for

    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    sibling = await make_project(db_session, team=team)
    now = datetime.now(tz=UTC)
    older = await make_scan(
        db_session, project=project, status="succeeded", created_at=now - timedelta(days=1)
    )
    await make_scan(db_session, project=project, status="succeeded", created_at=now)
    member = await make_user(db_session)
    await make_membership(db_session, user=member, team=team, role="viewer")
    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=elsewhere, role="group_admin")
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False, class_=AsyncSession)
    _, own_key = await issue_key(factory, issuer=member, project_id=project.id)
    _, sibling_key = await issue_key(factory, issuer=member, project_id=sibling.id)
    params = {
        "bad-commit": {"commit_sha": "zz"},
        "older-scan": {"scan_id": str(older.id)},
        "older-scan-other-commit": {"scan_id": str(older.id), "commit_sha": "a" * 40},
        "missing-scan": {"scan_id": str(uuid.uuid4())},
        "bad-commit-missing-scan": {"commit_sha": "zz", "scan_id": str(uuid.uuid4())},
        "malformed-scan": {"scan_id": "not-a-uuid"},
        "long-ref": {"ref": "r" * 256},
        "long-release": {"release": "v" * 101},
    }[probe]

    app = build_app()
    app.include_router(router)
    bearers = {
        "outsider": jwt_for(outsider),
        "sibling-key": sibling_key,
        "member": jwt_for(member),
        "own-key": own_key,
    }
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who, bearer in bearers.items():
            answers[who] = await client.get(
                f"/v1/projects/{project.id}/gate-result",
                params=params,
                headers={"authorization": f"Bearer {bearer}"},
            )
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    for who in ("outsider", "sibling-key"):
        assert answers[who].status_code == 404, (who, answers[who].text)
        assert answers[who].json()["title"] == "Project Not Found"
    # The state really answers differently for a caller who may read.
    for who in ("member", "own-key"):
        assert answers[who].status_code == member_status, (who, answers[who].text)
        assert answers[who].json()["title"] == member_title


# ---------------------------------------------------------------------------
# VEX export × release anchor: an outsider gets one 404 whether or not the
# label or scan exists.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("anchor", ["release", "scan_id"])
async def test_vex_export_hides_which_snapshots_exist(
    db_session: AsyncSession, anchor: str
) -> None:
    from httpx import ASGITransport, AsyncClient

    from api.v1.vex import router
    from tests._security_check_upload import build_app, jwt_for

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    scan = await make_scan(
        db_session, project=project, status="succeeded", scan_metadata={"release": "1.0"}
    )
    member = await make_user(db_session)
    await make_membership(db_session, user=member, team=team, role="viewer")
    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=elsewhere, role="group_admin")
    existing, missing = (
        ("1.0", "9.9") if anchor == "release" else (str(scan.id), str(uuid.uuid4()))
    )

    app = build_app()
    app.include_router(router)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:

        async def ask(user: object, value: str):
            return await client.get(
                f"/v1/projects/{project.id}/vex",
                params={anchor: value},
                headers={"authorization": f"Bearer {jwt_for(user)}"},
            )

        hidden = [await ask(outsider, existing), await ask(outsider, missing)]
        visible = [await ask(member, existing), await ask(member, missing)]
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert [r.status_code for r in hidden] == [404, 404], [r.text for r in hidden]
    keys = ("title", "detail")
    assert {k: hidden[0].json()[k] for k in keys} == {k: hidden[1].json()[k] for k in keys}
    # The anchor really tells the two apart for a caller who may read.
    assert [r.status_code for r in visible] == [200, 404], [r.text for r in visible]


# ---------------------------------------------------------------------------
# deployment report (3-14): an outsider or another project's key gets the
# hidden project's 404, a viewer or a read-only key the 403, before the
# archived or not-linked 409 and the foreign-scan or body 422.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("probe", "member_status"),
    [("archived", 409), ("not-linked", 409), ("foreign-scan", 422), ("bad-body", 422)],
)
async def test_deployment_report_hides_the_project_before_any_state(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    probe: str,
    member_status: int,
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient

    from api.v1.deployments import router
    from models.service import Service, ServiceProject
    from tests._security_check_upload import build_app, issue_key, jwt_for

    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.setenv("DEPLOYMENT_RECORDS_ENABLED", "true")
    monkeypatch.setattr("services.finding_priority_store.request_recompute", lambda **_kw: None)
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    sibling = await make_project(db_session, team=team)
    foreign = await make_scan(db_session, project=sibling, status="succeeded")
    service = Service(organization_id=org.id, owner_group_id=team.id, name="svc")
    db_session.add(service)
    await db_session.flush()
    if probe != "not-linked":
        db_session.add(ServiceProject(service_id=service.id, project_id=project.id))
    if probe == "archived":
        project.archived_at = datetime.now(tz=UTC)
    await db_session.commit()
    people = {}
    for name, group, role in (
        ("developer", team, "developer"),
        ("viewer", team, "viewer"),
        ("outsider", elsewhere, "group_admin"),
    ):
        people[name] = await make_user(db_session)
        await make_membership(db_session, user=people[name], team=group, role=role)
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False, class_=AsyncSession)
    _, own_key = await issue_key(factory, issuer=people["developer"], project_id=project.id)
    _, sibling_key = await issue_key(factory, issuer=people["developer"], project_id=sibling.id)
    _, read_key = await issue_key(
        factory, issuer=people["developer"], project_id=project.id, breadth="read_only"
    )
    body: dict[str, Any] = {
        "service_id": str(service.id),
        "environment": "production",
        "release_label": "v1",
    }
    if probe == "foreign-scan":
        body["scan_id"] = str(foreign.id)
    if probe == "bad-body":
        body["environment"] = "staging"

    app = build_app()
    app.include_router(router)
    bearers = {
        "outsider": jwt_for(people["outsider"]),
        "sibling-key": sibling_key,
        "viewer": jwt_for(people["viewer"]),
        "read-key": read_key,
        "developer": jwt_for(people["developer"]),
        "own-key": own_key,
    }
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who, bearer in bearers.items():
            answers[who] = await client.post(
                f"/v1/projects/{project.id}/deployments",
                json=body,
                headers={"authorization": f"Bearer {bearer}"},
            )
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    for who in ("outsider", "sibling-key"):
        assert answers[who].status_code == 404, (who, answers[who].text)
        assert answers[who].json()["title"] == "Project Not Found"
    for who in ("viewer", "read-key"):
        assert answers[who].status_code == 403, (who, answers[who].text)
    # The state really answers differently for a caller who may write.
    for who in ("developer", "own-key"):
        assert answers[who].status_code == member_status, (who, answers[who].text)


# ---------------------------------------------------------------------------
# approvals on security findings, holds and exceptions (stage 2a, 2a-07)
# ---------------------------------------------------------------------------


_SUBJECT_KINDS = ("security_finding", "hold", "exception")
_SUBJECT_COLUMN = {
    "security_finding": "security_finding_id",
    "hold": "hold_id",
    "exception": "exception_id",
}
_SUBJECT_TARGET = {"security_finding": "false_positive", "hold": "fixed", "exception": "approved"}


async def _subjects(db_session: AsyncSession, *, closed: bool):
    """A group with one subject of each kind, open or closed, and its people."""
    from datetime import UTC, date, datetime, timedelta

    from models import (
        FindingException,
        GatePolicy,
        SecurityCheckRun,
        SecurityCheckUnit,
        SecurityFinding,
        SecurityFindingHold,
    )

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    people = {}
    for name, where, role in (
        ("admin", team, "group_admin"),
        ("other_admin", team, "group_admin"),
        ("developer", team, "developer"),
        ("stranger", elsewhere, "group_admin"),
    ):
        user = await make_user(db_session)
        await make_membership(db_session, user=user, team=where, role=role)
        people[name] = user
    db_session.add(
        GatePolicy(
            organization_id=org.id,
            team_id=None,
            approval_required_statuses=["false_positive", "fixed"],
        )
    )
    now = datetime.now(tz=UTC)
    run = SecurityCheckRun(
        project_id=project.id,
        check_type="sast",
        source="sarif_upload",
        document_sha256="d" * 64,
        document_bytes=1,
    )
    unit = SecurityCheckUnit(
        project_id=project.id, check_type="sast", tool_family="t", scan_target=uuid.uuid4().hex
    )
    db_session.add_all([run, unit])
    await db_session.flush()
    subjects: dict[str, Any] = {
        "hold": SecurityFindingHold(
            project_id=project.id,
            check_type="sast",
            unit_id=unit.id,
            run_id=run.id,
            reason="drop",
            status="dismissed" if closed else "open",
            decided_at=now if closed else None,
        ),
        "security_finding": SecurityFinding(
            project_id=project.id,
            check_type="sast",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="t",
            rule_id="r",
            fingerprint_basis="line",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
            status=None if closed else "analyzing",
        ),
        "exception": FindingException(
            project_id=project.id,
            scope_kind="project_rule",
            check_type="sast",
            rule_id="r",
            justification="j",
            decision_kind="accept",
            requested_by_user_id=people["other_admin"].id,
            expires_on=date.today() + timedelta(days=9),
            status="rejected" if closed else "requested",
            reject_reason="no" if closed else None,
            closed_at=now if closed else None,
        ),
    }
    db_session.add_all(subjects.values())
    await db_session.commit()
    actors = {
        name: await principal_loaded_from_db(db_session, user=user) for name, user in people.items()
    }
    return team, actors, {kind: row.id for kind, row in subjects.items()}


@pytest.mark.parametrize("kind", _SUBJECT_KINDS)
@pytest.mark.parametrize("subject_state", ["closed", "already_open"])
async def test_approval_request_on_a_new_subject_hides_its_state(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    subject_state: str,
) -> None:
    """A member would get 409 (closed subject or open request); a stranger 404."""
    from models import TransitionApproval
    from services.finding_approval_service import (
        ApprovalSubjectState,
        request_approval,
    )
    from services.transition_approval_service import ApprovalAlreadyOpen, ApprovalNotFound

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    team, actors, ids = await _subjects(db_session, closed=subject_state == "closed")
    if subject_state == "already_open":
        row = TransitionApproval(
            team_id=team.id,
            target_status=_SUBJECT_TARGET[kind],
            justification="j",
            requested_by_user_id=actors["admin"].id,
        )
        setattr(row, _SUBJECT_COLUMN[kind], ids[kind])
        db_session.add(row)
        await db_session.commit()

    async def ask(actor: CurrentUser) -> None:
        await request_approval(
            db_session,
            actor,
            kind=kind,  # type: ignore[arg-type]
            subject_id=ids[kind],
            target_status=_SUBJECT_TARGET[kind],
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(ApprovalNotFound):
        await ask(actors["stranger"])
    member_error = ApprovalSubjectState if subject_state == "closed" else ApprovalAlreadyOpen
    with pytest.raises(member_error):
        await ask(actors["other_admin"])


@pytest.mark.parametrize("kind", _SUBJECT_KINDS)
@pytest.mark.parametrize("decided", ["approved", "rejected", "subject_closed"])
@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        ("stranger", "ApprovalNotFound"),
        ("developer", "ApprovalForbidden"),
        ("admin", "ApprovalSelfDecision"),
    ],
)
async def test_approval_decision_on_a_new_subject_hides_its_state(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    decided: str,
    caller: str,
    expected: str,
) -> None:
    """Decided requests and closed subjects are 409 only for the right person."""
    from datetime import UTC, datetime

    from models import TransitionApproval
    from services import finding_approval_service, transition_approval_service
    from services.finding_approval_service import decide_approval

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    team, actors, ids = await _subjects(db_session, closed=decided == "subject_closed")
    row = TransitionApproval(
        team_id=team.id,
        target_status=_SUBJECT_TARGET[kind],
        justification="j",
        requested_by_user_id=actors["admin"].id,
        state="pending" if decided == "subject_closed" else decided,
    )
    if decided != "subject_closed":
        row.decided_at = datetime.now(tz=UTC)
    setattr(row, _SUBJECT_COLUMN[kind], ids[kind])
    db_session.add(row)
    await db_session.commit()

    error = getattr(transition_approval_service, expected, None) or getattr(
        finding_approval_service, expected
    )
    with pytest.raises(error) as excinfo:
        await decide_approval(
            db_session, actors[caller], approval_id=row.id, approve=True, note="ok"
        )
    assert type(excinfo.value) is error


# ---------------------------------------------------------------------------
# Security finding writes (stage 2a, unit 2a-09)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("write", "state", "member_error"),
    [
        ("status", "archived", "FindingsProjectArchived"),
        ("status", "stale", "FindingStatusChanged"),
        ("status", "no_status", "FindingOutsideWorkflow"),
        ("status", "already_open", "ApprovalAlreadyOpen"),
        ("bulk", "archived", "FindingsProjectArchived"),
        ("bulk", "two_person", "FindingApprovalRequired"),
        ("assignment", "archived", "FindingsProjectArchived"),
        ("ticket", "archived", "FindingsProjectArchived"),
    ],
)
async def test_security_finding_writes_hide_the_state_from_strangers(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    write: str,
    state: str,
    member_error: str,
) -> None:
    """A member hears the 409; a stranger the hidden project's 404, a viewer 403."""
    from datetime import UTC, datetime

    from sqlalchemy import select, update

    from models import Project, SecurityFinding, TransitionApproval
    from services import security_check_project_errors as errors
    from services import security_finding_write_service as writes
    from services import transition_approval_service

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    team, actors, ids = await _subjects(db_session, closed=state == "no_status")
    finding_id = ids["security_finding"]
    project_id = (
        await db_session.execute(
            select(SecurityFinding.project_id).where(SecurityFinding.id == finding_id)
        )
    ).scalar_one()
    viewer = await make_user(db_session)
    await make_membership(db_session, user=viewer, team=team, role="viewer")
    actors["viewer"] = await principal_loaded_from_db(db_session, user=viewer)
    await db_session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == finding_id)
        .values(ticket_url="https://tracker.example.com/browse/SEC-1")
    )
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(tz=UTC))
        )
    if state == "already_open":
        db_session.add(
            TransitionApproval(
                team_id=team.id,
                target_status="false_positive",
                justification="j",
                requested_by_user_id=actors["admin"].id,
                security_finding_id=finding_id,
            )
        )
    await db_session.commit()
    target = "false_positive" if state in ("already_open", "two_person") else "exploitable"

    async def attempt(actor: CurrentUser) -> None:
        if write == "status":
            await writes.transition_finding(
                db_session,
                actor,
                project_id,
                finding_id,
                target=target,
                justification="the reason a reviewer can judge",
                expected_status="new" if state == "stale" else None,
                revocation_confirmed=False,
            )
        elif write == "bulk":
            await writes.bulk_transition(
                db_session,
                actor,
                project_id,
                finding_ids=[finding_id],
                secret=None,
                target=target,
                justification="the reason a reviewer can judge",
                revocation_confirmed=False,
            )
        elif write == "assignment":
            await writes.update_assignment(
                db_session, actor, project_id, finding_id, changes={"ticket_key": "SEC-2"}
            )
        else:
            await writes.refresh_ticket(db_session, actor, project_id, finding_id)

    with pytest.raises(errors.ProjectNotVisible):
        await attempt(actors["stranger"])
    with pytest.raises(errors.RoleInsufficient):
        await attempt(actors["viewer"])
    error = getattr(errors, member_error, None) or getattr(
        transition_approval_service, member_error
    )
    with pytest.raises(error):
        await attempt(actors["developer"])


# ---------------------------------------------------------------------------
# Approval requests: the role in the subject's group (2a-09 security review)
# ---------------------------------------------------------------------------


async def _sca_finding_in(db_session: AsyncSession, project_id: uuid.UUID) -> uuid.UUID:
    from models import Component, ComponentVersion, Project, Vulnerability, VulnerabilityFinding

    project = await db_session.get(Project, project_id)
    scan = await make_scan(db_session, project=project, status="succeeded")
    suffix = uuid.uuid4().hex
    component = Component(purl=f"pkg:npm/req-{suffix}", name=f"req-{suffix}", package_type="npm")
    db_session.add(component)
    await db_session.flush()
    cv = ComponentVersion(
        component_id=component.id,
        version="1.0.0",
        purl_with_version=f"pkg:npm/req-{suffix}@1.0.0",
    )
    vuln = Vulnerability(external_id=f"CVE-2026-{suffix.upper()}", source="trivy", severity="high")
    db_session.add_all([cv, vuln])
    await db_session.flush()
    finding = VulnerabilityFinding(
        scan_id=scan.id, component_version_id=cv.id, vulnerability_id=vuln.id
    )
    db_session.add(finding)
    await db_session.commit()
    await give_verdict(db_session, finding, status="analyzing")
    return finding.id


@pytest.mark.parametrize("kind", ("sca_finding", *_SUBJECT_KINDS))
async def test_a_viewer_of_the_group_cannot_ask_as_a_developer_elsewhere(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """The route's ``require_role("developer")`` reads the highest role held
    anywhere; the request is about one group, and there this caller views."""
    from sqlalchemy import select

    from models import SecurityFinding
    from services.finding_approval_service import request_approval
    from services.transition_approval_service import ApprovalForbidden

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    team, _actors, ids = await _subjects(db_session, closed=False)
    project_id = (
        await db_session.execute(
            select(SecurityFinding.project_id).where(SecurityFinding.id == ids["security_finding"])
        )
    ).scalar_one()
    elsewhere = await make_team(db_session, organization=await _org_of(db_session, team))
    user = await make_user(db_session)
    await make_membership(db_session, user=user, team=team, role="viewer")
    await make_membership(db_session, user=user, team=elsewhere, role="developer")
    actor = await principal_loaded_from_db(db_session, user=user)
    if kind == "sca_finding":
        ids["sca_finding"] = await _sca_finding_in(db_session, project_id)
    target = {**_SUBJECT_TARGET, "sca_finding": "false_positive"}[kind]

    with pytest.raises(ApprovalForbidden) as excinfo:
        await request_approval(
            db_session,
            actor,
            kind=kind,  # type: ignore[arg-type]
            subject_id=ids[kind],
            target_status=target,
            justification="the reason a reviewer can judge",
        )
    # The group's own floor answers first, for a hold too (which then also
    # needs a Team Admin).
    assert "role >= developer" in str(excinfo.value)


@pytest.mark.parametrize("archived", [False, True])
async def test_an_sca_suppressed_request_answers_after_access_and_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, archived: bool
) -> None:
    """Stage 2b-17: an SCA finding keeps the SCA vocabulary, so a Team Admin's
    request for ``suppressed`` opens and its approval applies. Access and
    state still answer first: a stranger hears 404, a developer 403 for the
    grade, a project archived 409 (rule 1). On the decision, a stranger 404
    before the asker's 403, and a second Team Admin moves the identity row."""
    from sqlalchemy import select

    from models import GatePolicy, SecurityFinding
    from services.finding_approval_service import (
        ApprovalSubjectState,
        decide_approval,
        request_approval,
    )
    from services.transition_approval_service import (
        ApprovalForbidden,
        ApprovalNotFound,
        ApprovalSelfDecision,
    )
    from services.vulnerability_service import VulnerabilityForbidden
    from tests._verdicts import identity_of

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    team, actors, ids = await _subjects(db_session, closed=False)
    project_id = (
        await db_session.execute(
            select(SecurityFinding.project_id).where(SecurityFinding.id == ids["security_finding"])
        )
    ).scalar_one()
    db_session.add(
        GatePolicy(
            organization_id=team.organization_id,
            team_id=team.id,
            approval_required_statuses=["suppressed"],
        )
    )
    await db_session.commit()
    finding_id = await _sca_finding_in(db_session, project_id)
    if archived:
        from datetime import UTC, datetime

        from sqlalchemy import update

        from models import Project

        await db_session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(UTC))
        )
        await db_session.commit()

    async def ask(actor: CurrentUser) -> Any:
        return await request_approval(
            db_session,
            actor,
            kind="sca_finding",
            subject_id=finding_id,
            target_status="suppressed",
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(ApprovalNotFound):
        await ask(actors["stranger"])
    with pytest.raises((ApprovalForbidden, VulnerabilityForbidden)):
        await ask(actors["developer"])
    if archived:
        with pytest.raises(ApprovalSubjectState) as state:
            await ask(actors["admin"])
        assert "archived" in str(state.value)
        return
    opened = await ask(actors["admin"])
    approval_id = opened.row.id

    async def decide(actor: CurrentUser) -> Any:
        return await decide_approval(
            db_session, actor, approval_id=approval_id, approve=True, note=None
        )

    with pytest.raises(ApprovalNotFound):
        await decide(actors["stranger"])
    with pytest.raises(ApprovalSelfDecision):
        await decide(actors["admin"])
    decided = await decide(actors["other_admin"])
    assert decided.row.state == "approved"
    assert (await identity_of(db_session, finding_id)).verdict_status == "suppressed"


async def _org_of(db_session: AsyncSession, team: Any) -> Any:
    from models import Organization

    return await db_session.get(Organization, team.organization_id)


# ---------------------------------------------------------------------------
# Approval requests and decisions on an archived project (2a-09 review)
# ---------------------------------------------------------------------------


async def _archive_project_of(db_session: AsyncSession, finding_id: uuid.UUID) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import select, update

    from models import Project, SecurityFinding

    project_id = (
        await db_session.execute(
            select(SecurityFinding.project_id).where(SecurityFinding.id == finding_id)
        )
    ).scalar_one()
    await db_session.execute(
        update(Project).where(Project.id == project_id).values(archived_at=datetime.now(tz=UTC))
    )
    await db_session.commit()


@pytest.mark.parametrize("kind", ["security_finding", "hold"])
async def test_an_archived_projects_subject_takes_no_request(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    from services.finding_approval_service import ApprovalSubjectState, request_approval
    from services.transition_approval_service import ApprovalNotFound

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _team, actors, ids = await _subjects(db_session, closed=False)
    await _archive_project_of(db_session, ids["security_finding"])

    async def ask(actor: CurrentUser) -> None:
        await request_approval(
            db_session,
            actor,
            kind=kind,  # type: ignore[arg-type]
            subject_id=ids[kind],
            target_status=_SUBJECT_TARGET[kind],
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(ApprovalNotFound):
        await ask(actors["stranger"])
    with pytest.raises(ApprovalSubjectState) as excinfo:
        await ask(actors["other_admin"])
    assert "archived" in str(excinfo.value)


@pytest.mark.parametrize("approve", [True, False])
async def test_an_archived_projects_finding_request_is_only_rejected(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, approve: bool
) -> None:
    from models import TransitionApproval
    from services.finding_approval_service import ApprovalSubjectState, decide_approval
    from services.transition_approval_service import ApprovalNotFound

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    team, actors, ids = await _subjects(db_session, closed=False)
    row = TransitionApproval(
        team_id=team.id,
        target_status="false_positive",
        justification="the reason a reviewer can judge",
        requested_by_user_id=actors["admin"].id,
        security_finding_id=ids["security_finding"],
    )
    db_session.add(row)
    await db_session.commit()
    await _archive_project_of(db_session, ids["security_finding"])

    async def decide(actor: CurrentUser) -> Any:
        return await decide_approval(
            db_session, actor, approval_id=row.id, approve=approve, note="a note on it"
        )

    with pytest.raises(ApprovalNotFound):
        await decide(actors["stranger"])
    if approve:
        with pytest.raises(ApprovalSubjectState) as excinfo:
            await decide(actors["other_admin"])
        assert "archived" in str(excinfo.value)
    else:
        view = await decide(actors["other_admin"])
        assert view.row.state == "rejected"


# ---------------------------------------------------------------------------
# Holds and scan target retirement (stage 2a, unit 2a-10)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("write", "state"),
    [
        ("release", "archived"),
        ("release", "closed"),
        ("dismiss", "archived"),
        ("dismiss", "closed"),
        ("retire", "archived"),
        ("retire", "retired"),
    ],
)
async def test_hold_and_retirement_writes_hide_the_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, write: str, state: str
) -> None:
    """A Team Admin hears the 409 (or the per-hold 409 row); a stranger the
    hidden project's 404, a developer of the group 403."""
    from datetime import UTC, datetime

    from sqlalchemy import update

    from models import Project, SecurityCheckUnit, SecurityFindingHold
    from services import security_check_project_errors as errors
    from services import security_finding_hold_service as hold_service

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _team, actors, ids = await _subjects(db_session, closed=state == "closed")
    hold = await db_session.get(SecurityFindingHold, ids["hold"])
    assert hold is not None
    project_id, unit_id = hold.project_id, hold.unit_id
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(tz=UTC))
        )
    if state == "retired":
        await db_session.execute(
            update(SecurityCheckUnit)
            .where(SecurityCheckUnit.id == unit_id)
            .values(retired_at=datetime.now(tz=UTC), retired_kind="auto")
        )
    await db_session.commit()

    async def attempt(actor: CurrentUser) -> Any:
        if write == "retire":
            return await hold_service.retire_targets(
                db_session, actor, project_id, "sast", unit_ids=[unit_id], reason="the reason"
            )
        return await hold_service.decide_holds(
            db_session,
            actor,
            project_id,
            "sast",
            action=write,  # type: ignore[arg-type]
            hold_ids=[ids["hold"]],
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(errors.ProjectNotVisible):
        await attempt(actors["stranger"])
    with pytest.raises(errors.RoleInsufficient):
        await attempt(actors["developer"])
    if state == "closed":
        [row] = await attempt(actors["admin"])
        # The run behind this hold names no designation: a release is a
        # super admin's (403 first); a dismissal reaches the closed hold.
        expected = (403, "designator_unknown") if write == "release" else (409, "hold_closed")
        assert (row.status_code, row.error) == expected
        return
    member_error = (
        errors.FindingsProjectArchived if state == "archived" else errors.UnitAlreadyRetired
    )
    with pytest.raises(member_error):
        await attempt(actors["admin"])


async def _secondary_sca(db_session: AsyncSession) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """An SCA finding with a status and an SCA hold, in a gate pinned to the
    portal's own scan (its uploads are the secondary source)."""
    from datetime import UTC, datetime

    from sqlalchemy import select, update

    from models import (
        ProjectSecurityCheckSetting,
        SecurityCheckUnit,
        SecurityFinding,
        SecurityFindingHold,
    )

    team, actors, ids = await _subjects(db_session, closed=False)
    hold = await db_session.get(SecurityFindingHold, ids["hold"])
    assert hold is not None
    project_id = hold.project_id
    # The fixtures are SAST; move them to the SCA gate.
    await db_session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == ids["security_finding"])
        .values(check_type="sca")
    )
    unit = SecurityCheckUnit(
        project_id=project_id, check_type="sca", tool_family="t", scan_target=uuid.uuid4().hex
    )
    db_session.add(unit)
    await db_session.flush()
    from models import SecurityCheckRun

    run = SecurityCheckRun(
        project_id=project_id,
        check_type="sca",
        source="sarif_upload",
        document_sha256="e" * 64,
        document_bytes=1,
    )
    db_session.add(run)
    await db_session.flush()
    sca_hold = SecurityFindingHold(
        project_id=project_id, check_type="sca", unit_id=unit.id, run_id=run.id, reason="drop"
    )
    db_session.add(sca_hold)
    db_session.add(
        ProjectSecurityCheckSetting(
            project_id=project_id,
            check_type="sca",
            baseline_source="self_scan",
            baseline_source_origin="pinned",
            baseline_source_reason="the portal scans it",
            baseline_source_changed_at=datetime.now(tz=UTC),
        )
    )
    await db_session.commit()
    viewer = await make_user(db_session)
    await make_membership(db_session, user=viewer, team=team, role="viewer")
    actors["viewer"] = await principal_loaded_from_db(db_session, user=viewer)
    found = (
        await db_session.execute(
            select(SecurityFinding.id).where(SecurityFinding.id == ids["security_finding"])
        )
    ).scalar_one()
    return (
        project_id,
        actors,
        {"finding": found, "hold": sca_hold.id},
    )


async def test_a_secondary_gate_s_status_change_hides_the_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import security_check_project_errors as errors
    from services import security_finding_write_service as writes

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    project_id, actors, ids = await _secondary_sca(db_session)

    async def attempt(actor: CurrentUser) -> Any:
        return await writes.transition_finding(
            db_session,
            actor,
            project_id,
            ids["finding"],
            target="exploitable",
            justification="the reason a reviewer can judge",
            expected_status=None,
            revocation_confirmed=False,
        )

    with pytest.raises(errors.ProjectNotVisible):
        await attempt(actors["stranger"])
    with pytest.raises(errors.RoleInsufficient):
        await attempt(actors["viewer"])
    with pytest.raises(errors.FindingSecondarySource):
        await attempt(actors["developer"])


@pytest.mark.parametrize("kind", ["security_finding", "hold"])
async def test_a_secondary_gate_s_request_hides_the_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    from services.finding_approval_service import ApprovalSecondarySource, request_approval
    from services.transition_approval_service import ApprovalForbidden, ApprovalNotFound

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _project_id, actors, ids = await _secondary_sca(db_session)
    subject = ids["finding"] if kind == "security_finding" else ids["hold"]
    target = "false_positive" if kind == "security_finding" else "fixed"

    async def attempt(actor: CurrentUser) -> Any:
        return await request_approval(
            db_session,
            actor,
            kind=kind,  # type: ignore[arg-type]
            subject_id=subject,
            target_status=target,
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(ApprovalNotFound):
        await attempt(actors["stranger"])
    with pytest.raises(ApprovalForbidden):
        await attempt(actors["viewer"])
    with pytest.raises(ApprovalSecondarySource):
        await attempt(actors["admin"])


async def test_a_secondary_gate_s_hold_release_hides_the_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import security_check_project_errors as errors
    from services import security_finding_hold_service as hold_service

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    project_id, actors, ids = await _secondary_sca(db_session)

    async def attempt(actor: CurrentUser) -> Any:
        return await hold_service.decide_holds(
            db_session,
            actor,
            project_id,
            "sca",
            action="release",
            hold_ids=[ids["hold"]],
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(errors.ProjectNotVisible):
        await attempt(actors["stranger"])
    with pytest.raises(errors.RoleInsufficient):
        await attempt(actors["developer"])
    # Its run names no designation, so a Team Admin hears the designator
    # first (403); a super admin reaches the state.
    [row] = await attempt(actors["admin"])
    assert (row.status_code, row.error) == (403, "designator_unknown")
    root = await make_user(db_session, is_superuser=True)
    [row] = await attempt(await principal_loaded_from_db(db_session, user=root))
    assert (row.status_code, row.error) == (409, "secondary_source")


@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        ("stranger", "ProjectNotVisible"),
        ("developer", "RoleInsufficient"),
        ("admin", (403, "baseline_key_holder")),
        ("other_admin", (409, "secondary_source")),
    ],
)
async def test_a_portal_hold_on_a_sarif_judged_pair_answers_who_before_what(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, caller: str, expected: Any
) -> None:
    """Unit 2b-11b: a portal unit's hold whose run pins the Team Admin who
    asked for the scan, on a pair an upload judges (no cutover, so the hold
    is the secondary source's, 409). The requester hears the 403 row before
    the 409; another Team Admin reaches the state; strangers and developers
    hear the project's 404 and the role's 403 first."""
    from models import Scan, SecurityCheckRun, SecurityCheckUnit, SecurityFindingHold
    from services import security_check_project_errors as errors
    from services import security_finding_hold_service as hold_service
    from services.security_check_baseline_source import PORTAL_TOOL_FAMILY

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _team, actors, ids = await _subjects(db_session, closed=False)
    sast_hold = await db_session.get(SecurityFindingHold, ids["hold"])
    assert sast_hold is not None
    project_id = sast_hold.project_id
    scan = Scan(
        project_id=project_id,
        kind="source",
        status="succeeded",
        progress_percent=100,
        requested_by_user_id=actors["admin"].id,
        scan_metadata={"ref": "main"},
    )
    db_session.add(scan)
    await db_session.flush()
    run = SecurityCheckRun(
        project_id=project_id,
        check_type="sca",
        source="self_scan",
        scan_id=scan.id,
        processing_status="completed",
        baseline_eligible=False,
        baseline_ineligible_reasons=["self_scan"],
        scan_starter="user",
        scan_requester_id=actors["admin"].id,
    )
    unit = SecurityCheckUnit(
        project_id=project_id,
        check_type="sca",
        tool_family=PORTAL_TOOL_FAMILY,
        scan_target="source:",
    )
    db_session.add_all([run, unit])
    await db_session.flush()
    hold = SecurityFindingHold(
        project_id=project_id, check_type="sca", unit_id=unit.id, run_id=run.id, reason="drop"
    )
    db_session.add(hold)
    await db_session.commit()

    async def attempt(actor: CurrentUser) -> Any:
        return await hold_service.decide_holds(
            db_session,
            actor,
            project_id,
            "sca",
            action="release",
            hold_ids=[hold.id],
            justification="the reason a reviewer can judge",
        )

    if isinstance(expected, str):
        with pytest.raises(getattr(errors, expected)):
            await attempt(actors[caller])
        return
    [row] = await attempt(actors[caller])
    assert (row.status_code, row.error) == expected


async def test_a_retirer_s_release_refusal_stays_behind_the_permission_gate(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A super admin retires the target, so the designator rule lets them
    reach the hold; the retirer rule then refuses (403 row). Strangers and
    developers hear the project's 404 and the role's 403 first."""
    from sqlalchemy import select

    from models import SecurityFindingHold, SecurityFindingTarget
    from services import security_check_project_errors as errors
    from services import security_finding_hold_service as hold_service

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _team, actors, ids = await _subjects(db_session, closed=False)
    hold = await db_session.get(SecurityFindingHold, ids["hold"])
    assert hold is not None
    project_id, unit_id = hold.project_id, hold.unit_id
    # Give the unit a present target and a current run so retiring holds it.
    from sqlalchemy import update

    from models import SecurityCheckUnit

    await db_session.execute(
        update(SecurityCheckUnit)
        .where(SecurityCheckUnit.id == unit_id)
        .values(current_run_id=hold.run_id)
    )
    db_session.add(
        SecurityFindingTarget(
            finding_id=ids["security_finding"],
            unit_id=unit_id,
            project_id=project_id,
            check_type="sast",
            state="present",
        )
    )
    await db_session.commit()
    root = await principal_loaded_from_db(
        db_session, user=await make_user(db_session, is_superuser=True)
    )
    await hold_service.retire_targets(
        db_session, root, project_id, "sast", unit_ids=[unit_id], reason="the stack was removed"
    )
    retirement = (
        await db_session.execute(
            select(SecurityFindingHold.id).where(
                SecurityFindingHold.unit_id == unit_id,
                SecurityFindingHold.reason == "unit_retired",
            )
        )
    ).scalar_one()

    async def attempt(actor: CurrentUser) -> Any:
        return await hold_service.decide_holds(
            db_session,
            actor,
            project_id,
            "sast",
            action="release",
            hold_ids=[retirement],
            justification="the reason a reviewer can judge",
        )

    with pytest.raises(errors.ProjectNotVisible):
        await attempt(actors["stranger"])
    with pytest.raises(errors.RoleInsufficient):
        await attempt(actors["developer"])
    [row] = await attempt(root)
    assert (row.status_code, row.error) == (403, "target_retirer")


# ---------------------------------------------------------------------------
# Finding exceptions (stage 2a, unit 2a-11)
# ---------------------------------------------------------------------------


async def _exception_scene(db_session: AsyncSession):
    """A project with one finding, an approved and a rejected exception, and people."""
    from datetime import UTC, datetime, timedelta

    from models import FindingException, SecurityFinding

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    people = {}
    for name, where, role in (
        ("admin", team, "group_admin"),
        ("other_admin", team, "group_admin"),
        ("developer", team, "developer"),
        ("viewer", team, "viewer"),
        ("stranger", elsewhere, "group_admin"),
    ):
        user = await make_user(db_session)
        await make_membership(db_session, user=user, team=where, role=role)
        people[name] = user
    now = datetime.now(tz=UTC)
    finding = SecurityFinding(
        project_id=project.id,
        check_type="sast",
        fingerprint=uuid.uuid4().hex * 2,
        fingerprint_version=1,
        tool_family="t",
        rule_id="r",
        fingerprint_basis="line",
        severity="high",
        first_seen_at=now,
        last_seen_at=now,
        first_seen_baseline_at=now,
        last_seen_baseline_at=now,
        status="new",
    )
    db_session.add(finding)
    await db_session.flush()
    common = {
        "project_id": project.id,
        "justification": "the reason a reviewer can judge",
        "decision_kind": "accept",
        "requested_by_user_id": people["other_admin"].id,
        "expires_on": now.date() + timedelta(days=9),
    }
    approved = FindingException(
        scope_kind="project_rule",
        check_type="sast",
        rule_id="r",
        status="approved",
        approver_user_id=people["admin"].id,
        approved_at=now,
        **common,
    )
    rejected = FindingException(
        scope_kind="finding",
        check_type="sast",
        security_finding_id=finding.id,
        status="rejected",
        reject_reason="no",
        closed_at=now,
        **common,
    )
    group_rule = FindingException(
        group_id=team.id,
        scope_kind="group_rule",
        check_type="sast",
        rule_id="r",
        justification="the reason a reviewer can judge",
        decision_kind="accept",
        requested_by_user_id=people["other_admin"].id,
        expires_on=now.date() + timedelta(days=9),
    )
    db_session.add_all([approved, rejected, group_rule])
    await db_session.commit()
    actors = {
        name: await principal_loaded_from_db(db_session, user=user) for name, user in people.items()
    }
    return (
        project,
        team,
        finding,
        actors,
        {
            "approved": approved.id,
            "rejected": rejected.id,
            "group_rule": group_rule.id,
        },
    )


@pytest.mark.parametrize("state", ["archived", "already_open", "secondary_source"])
async def test_asking_for_an_exception_hides_the_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """A member hears the 409; a stranger the hidden project's 404, a viewer 403."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    from models import Project
    from schemas.finding_exception import ProjectExceptionCreate
    from services import finding_exception_errors as exc_errors
    from services import finding_exception_service as svc
    from services import security_check_project_errors as errors

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    project, _team, finding, actors, _ids = await _exception_scene(db_session)
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project.id).values(archived_at=datetime.now(tz=UTC))
        )
        await db_session.commit()
    if state == "secondary_source":
        from models import ProjectSecurityCheckSetting, SecurityFinding

        now = datetime.now(tz=UTC)
        finding = SecurityFinding(
            project_id=project.id,
            check_type="sca",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            rule_id="CVE-2026-0001",
            fingerprint_basis="package",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
        )
        db_session.add_all(
            [
                finding,
                ProjectSecurityCheckSetting(
                    project_id=project.id,
                    check_type="sca",
                    not_applicable=False,
                    baseline_source="self_scan",
                    baseline_source_origin="pinned",
                    baseline_source_reason="the portal scans it",
                    baseline_source_changed_at=now,
                ),
            ]
        )
        await db_session.commit()
    project_id = project.id
    body = ProjectExceptionCreate(
        scope_kind="project_rule" if state == "already_open" else "finding",
        security_finding_id=None if state == "already_open" else finding.id,
        check_type="sast" if state == "already_open" else None,
        rule_id="r" if state == "already_open" else None,
        justification="the reason a reviewer can judge",
        decision_kind="accept",
        expires_on=datetime.now(tz=UTC).date() + timedelta(days=5),
    )

    async def attempt(name: str) -> None:
        await svc.create_project_exception(db_session, actors[name], project_id, body)

    with pytest.raises(errors.ProjectNotVisible):
        await attempt("stranger")
    with pytest.raises(errors.RoleInsufficient):
        await attempt("viewer")
    member_error = {
        "archived": errors.FindingsProjectArchived,
        "already_open": exc_errors.ExceptionAlreadyOpen,
        "secondary_source": exc_errors.ExceptionSecondarySource,
    }[state]
    with pytest.raises(member_error):
        await attempt("admin")


@pytest.mark.parametrize("state", ["archived", "not_approved"])
async def test_revoking_an_exception_hides_the_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """Stranger 404, viewer 403, a developer who did not ask 403, then the 409."""
    from datetime import UTC, datetime

    from sqlalchemy import update

    from models import Project
    from services import finding_exception_errors as exc_errors
    from services import finding_exception_service as svc
    from services import security_check_project_errors as errors

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    project, _team, _finding, actors, ids = await _exception_scene(db_session)
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project.id).values(archived_at=datetime.now(tz=UTC))
        )
        await db_session.commit()
    target = ids["approved"] if state == "archived" else ids["rejected"]
    project_id = project.id

    async def attempt(name: str) -> None:
        await svc.revoke_project_exception(
            db_session, actors[name], project_id, target, reason="no longer needed"
        )

    with pytest.raises(errors.ProjectNotVisible):
        await attempt("stranger")
    with pytest.raises(errors.RoleInsufficient):
        await attempt("viewer")
    with pytest.raises(exc_errors.ExceptionRevokeForbidden):
        await attempt("developer")
    member_error = (
        errors.FindingsProjectArchived if state == "archived" else exc_errors.ExceptionNotApproved
    )
    with pytest.raises(member_error):
        await attempt("admin")


async def test_a_group_rule_hides_its_state_from_strangers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import UTC, datetime, timedelta

    from schemas.finding_exception import GroupExceptionCreate
    from services import finding_exception_errors as exc_errors
    from services import finding_exception_service as svc

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    _project, team, _finding, actors, ids = await _exception_scene(db_session)
    # Read now: a refused call rolls back, and the rollback expires the row.
    team_id = team.id
    body = GroupExceptionCreate(
        check_type="sast",
        rule_id="r",
        justification="the reason a reviewer can judge",
        decision_kind="accept",
        expires_on=datetime.now(tz=UTC).date() + timedelta(days=5),
    )

    async def ask(name: str) -> None:
        await svc.create_group_exception(db_session, actors[name], team_id, body)

    async def revoke(name: str) -> None:
        await svc.revoke_group_exception(
            db_session, actors[name], team_id, ids["group_rule"], reason="no longer needed"
        )

    for attempt, member_error in (
        (ask, exc_errors.ExceptionAlreadyOpen),
        (revoke, exc_errors.ExceptionNotApproved),
    ):
        with pytest.raises(exc_errors.GroupNotVisible):
            await attempt("stranger")
        with pytest.raises(exc_errors.GroupRoleInsufficient):
            await attempt("viewer")
        with pytest.raises(member_error):
            await attempt("admin")
    with pytest.raises(exc_errors.GroupRoleInsufficient):
        await ask("developer")
    with pytest.raises(exc_errors.ExceptionRevokeForbidden):
        await revoke("developer")


# ---------------------------------------------------------------------------
# VEX import on a cut-over pair (stage 2b, unit 2b-08b)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["archived", "lock_held"])
@pytest.mark.parametrize(
    ("actor_kind", "status"),
    [("outsider", 404), ("developer", 403), ("team_admin", None)],
)
async def test_vex_import_on_a_cut_over_pair_hides_the_state_from_strangers(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    actor_kind: str,
    status: int | None,
) -> None:
    """The import's 404 (another team) and 403 (a member below Team Admin)
    come from the project check, before the judgment lock is awaited and
    before the archived refusal: a stranger neither waits for the lock nor
    learns the project is archived. The Team Admin hears the state: 409 for
    an archived project, 503 with ``Retry-After`` while the lock is held."""
    import json as _json
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient
    from sqlalchemy import update
    from sqlalchemy.dialects.postgresql import insert

    from core.db import sync_session_scope
    from core.security import create_access_token
    from models import Project, SecurityCheckJudgmentState, SecurityFinding
    from services import vex_import
    from services.security_check_ingest_service import acquire_judgment_lock

    monkeypatch.setattr(vex_import, "security_finding_api_lock_timeout_seconds", lambda: 1)
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    project_id = project.id
    finding_id = await _sca_finding_in(db_session, project_id)
    scan_id = (
        await db_session.execute(
            sa_select(VulnerabilityFinding.scan_id).where(VulnerabilityFinding.id == finding_id)
        )
    ).scalar_one()
    await db_session.execute(
        update(Project).where(Project.id == project_id).values(latest_scan_id=scan_id)
    )
    cve, purl = (
        await db_session.execute(
            sa_select(Vulnerability.external_id, ComponentVersion.purl_with_version)
            .join(VulnerabilityFinding, VulnerabilityFinding.vulnerability_id == Vulnerability.id)
            .join(
                ComponentVersion,
                ComponentVersion.id == VulnerabilityFinding.component_version_id,
            )
            .where(VulnerabilityFinding.id == finding_id)
        )
    ).one()
    await db_session.execute(
        insert(SecurityCheckJudgmentState)
        .values(
            project_id=project_id, check_type="sca", sca_verdict_cutover_at=datetime.now(tz=UTC)
        )
        .on_conflict_do_nothing()
    )
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(tz=UTC))
        )
    caller = await make_user(db_session)
    where, role = {
        "outsider": (elsewhere, "group_admin"),
        "developer": (team, "developer"),
        "team_admin": (team, "group_admin"),
    }[actor_kind]
    await make_membership(db_session, user=caller, team=where, role=role)
    await db_session.commit()
    raw = _json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {"vulnerability": {"name": cve}, "products": [{"@id": purl}], "status": "fixed"}
            ],
        }
    ).encode()

    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    with sync_session_scope() as holder:
        if state == "lock_held":
            acquire_judgment_lock(holder, project_id, "sca")
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.post(
                f"/v1/projects/{project_id}/vex/import",
                headers={"Authorization": f"Bearer {create_access_token(subject=str(caller.id))}"},
                files={"upload": ("vex.json", raw, "application/json")},
            )
        holder.rollback()

    expected = status or (409 if state == "archived" else 503)
    assert response.status_code == expected, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    if expected == 404:
        assert response.json()["detail"] == "Project not found."
    if expected in (404, 403):
        assert "archived" not in response.text
        assert "Retry-After" not in response.headers
    if expected == 503:
        assert response.headers["Retry-After"] == "5"
    if expected == 409:
        assert response.json()["type"].endswith("security-check-project-archived")
    status_now = (
        await db_session.execute(
            sa_select(SecurityFinding.verdict_status)
            .join(
                VulnerabilityFinding, VulnerabilityFinding.security_finding_id == SecurityFinding.id
            )
            .where(VulnerabilityFinding.id == finding_id)
        )
    ).scalar_one()
    assert status_now == "analyzing"


# ---------------------------------------------------------------------------
# SCA writes on a pair cut over to the findings layer (unit 2b-08a)
# ---------------------------------------------------------------------------
#
# A cut-over pair adds 409s to the SCA API (an archived project, the ticket
# changed during a check) and moves two (a stale ``if_match`` now compares
# the identity row; the stage 2a ``expected_status`` of a package finding
# compares the person's verdict). A stranger hears the hidden finding's 404
# and a developer asking for a Team Admin's target the 403, before any of
# them. The SCA routes' own role floor (developer) is the router's
# ``require_role``; the stage 2a write checks its viewer here.

_SCA_CUT_STATES = [
    ("status", "archived", "VulnerabilityProjectArchived"),
    ("status", "stale", "VulnerabilityConflict"),
    ("assignment", "archived", "VulnerabilityProjectArchived"),
    ("assignment", "stale", "VulnerabilityConflict"),
    ("bulk", "archived", "VulnerabilityProjectArchived"),
    ("ticket", "archived", "TicketProjectArchived"),
    ("ticket", "changed", "TicketChanged"),
    ("2a_status", "stale", "FindingStatusChanged"),
    ("2a_status", "archived", "FindingsProjectArchived"),
]


@pytest.mark.parametrize(("write", "state", "member_error"), _SCA_CUT_STATES)
async def test_sca_writes_on_a_cut_over_pair_hide_the_state_from_strangers(
    sync_session: Any,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    write: str,
    state: str,
    member_error: str,
) -> None:
    from datetime import UTC, datetime

    import sqlalchemy as sa

    from models import Membership, Project, ProjectSecurityCheckSetting, User
    from services import security_check_project_errors as errors
    from services import security_finding_write_service as writes
    from services import ticket_status_service
    from services import vulnerability_service as vulns
    from tests._helpers import principal_for
    from tests.integration._sca_verdict_world import AXIOS, World, keys_of

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    world = World(sync_session)
    scan_id = world.scan(ref="main")
    rows = world.persist(scan_id)
    identities = world.link(rows)
    key = keys_of(rows, AXIOS)[0]
    vid, fid = rows[key], identities[key]
    world.cut_over()
    ticket = "https://tracker.example.com/browse/SEC-1"
    world.set_finding(fid, status="new", observed_by=["sarif", "portal"], ticket_url=ticket)
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="sca",
            baseline_source="sarif_upload",
            baseline_source_origin="automatic",
            baseline_source_changed_at=datetime.now(tz=UTC),
        )
    )
    admin_user = User(
        email=f"admin-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="A"
    )
    viewer_user = User(
        email=f"viewer-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="V"
    )
    world.s.add_all([admin_user, viewer_user])
    world.s.flush()
    world.s.add_all(
        [
            Membership(user_id=admin_user.id, team_id=world.group.id, role="group_admin"),
            Membership(user_id=viewer_user.id, team_id=world.group.id, role="viewer"),
        ]
    )
    if state == "archived":
        world.s.execute(
            sa.update(Project)
            .where(Project.id == world.project.id)
            .values(archived_at=sa.func.now())
        )
    world.s.commit()
    actors = {
        "stranger": principal_for(world.stranger),
        "viewer": principal_for(viewer_user, team_ids=[world.group.id], role="viewer"),
        "developer": world.actor,
        "admin": principal_for(admin_user, team_ids=[world.group.id], role="group_admin"),
    }
    stale = datetime(2000, 1, 1, tzinfo=UTC)

    async def tracker(_session: Any, **_kwargs: Any) -> Any:
        if state == "changed":
            world.set_finding(fid, ticket_url="https://tracker.example.com/browse/SEC-2")
        return ticket_status_service.TicketCheck("Done", True, None)

    monkeypatch.setattr(ticket_status_service, "check_ticket", tracker)

    async def attempt(name: str, target: str = "analyzing") -> None:
        actor = actors[name]
        async with db_factory() as session:
            if write == "status":
                await vulns.update_vulnerability_status(
                    session,
                    finding_id=vid,
                    actor=actor,
                    target_status=target,
                    if_match=stale if state == "stale" else None,
                )
            elif write == "assignment":
                await vulns.update_finding_assignment(
                    session,
                    finding_id=vid,
                    actor=actor,
                    changes={"ticket_key": "SEC-9"},
                    if_match=stale if state == "stale" else None,
                )
            elif write == "bulk":
                await vulns.bulk_transition_status(
                    session,
                    project_id=world.project.id,
                    actor=actor,
                    finding_ids=[vid],
                    target_status=target,
                )
            elif write == "ticket":
                await ticket_status_service.refresh_ticket_status(
                    session, finding_id=vid, actor=actor
                )
            else:
                await writes.transition_finding(
                    session,
                    actor,
                    world.project.id,
                    fid,
                    target=target,
                    justification="the reason a reviewer can judge",
                    # The lifecycle is new as well; the person's verdict is
                    # NULL, read as new. "analyzing" is neither.
                    expected_status="analyzing" if state == "stale" else None,
                    revocation_confirmed=False,
                )

    stranger_error = {
        "ticket": ticket_status_service.FindingNotFound,
        "2a_status": errors.ProjectNotVisible,
    }.get(write, vulns.VulnerabilityNotFound)
    with pytest.raises(stranger_error):
        await attempt("stranger")
    if write == "2a_status":
        with pytest.raises(errors.RoleInsufficient):
            await attempt("viewer")
    if write in ("status", "2a_status"):
        grade_error = (
            vulns.VulnerabilityForbidden if write == "status" else errors.FindingTransitionForbidden
        )
        with pytest.raises(grade_error):
            await attempt("developer", target="suppressed")
    error = (
        getattr(vulns, member_error, None)
        or getattr(ticket_status_service, member_error, None)
        or getattr(errors, member_error)
    )
    with pytest.raises(error):
        await attempt("admin")


# ---------------------------------------------------------------------------
# SCA writes by a viewer of the finding's group who is a developer elsewhere
# (2b-08a security review)
# ---------------------------------------------------------------------------
#
# The SCA routes' ``require_role("developer")`` reads the principal's highest
# role across all groups. The service checks the role on the finding's own
# group (cascade-aware), after the existence check and before any state: a
# viewer there hears 403 where a developer there hears the 409.


@pytest.mark.parametrize("write", ["status", "assignment", "bulk", "ticket"])
async def test_a_viewer_of_the_group_cannot_change_its_sca_findings(
    sync_session: Any,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    write: str,
) -> None:
    import sqlalchemy as sa

    from models import Membership, Project, Team, User
    from services import ticket_status_service
    from services import vulnerability_service as vulns
    from tests._helpers import principal_for
    from tests.integration._sca_verdict_world import AXIOS, World, keys_of

    world = World(sync_session)
    scan_id = world.scan(ref="main")
    rows = world.persist(scan_id)
    identities = world.link(rows)
    key = keys_of(rows, AXIOS)[0]
    vid = rows[key]
    ticket = "https://tracker.example.com/browse/SEC-1"
    world.cut_over()
    world.set_finding(identities[key], status="new", ticket_url=ticket)
    elsewhere = Team(
        organization_id=world.group.organization_id,
        name=f"Elsewhere {uuid.uuid4().hex[:6]}",
        slug=f"elsewhere-{uuid.uuid4().hex[:6]}",
    )
    viewer_user = User(
        email=f"viewer-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="V"
    )
    world.s.add_all([elsewhere, viewer_user])
    world.s.flush()
    world.s.add_all(
        [
            Membership(user_id=viewer_user.id, team_id=world.group.id, role="viewer"),
            Membership(user_id=viewer_user.id, team_id=elsewhere.id, role="developer"),
        ]
    )
    # The state a developer of the group hears as 409.
    world.s.execute(
        sa.update(Project).where(Project.id == world.project.id).values(archived_at=sa.func.now())
    )
    world.s.commit()
    # Highest role developer, so the route's floor lets the caller through.
    viewer = principal_for(
        viewer_user,
        team_ids=[world.group.id, elsewhere.id],
        role="developer",
        team_roles={world.group.id: "viewer", elsewhere.id: "developer"},
    )

    async def tracker(_session: Any, **_kwargs: Any) -> Any:
        world.set_finding(identities[key], ticket_url=ticket + "-moved")
        return ticket_status_service.TicketCheck("Done", True, None)

    monkeypatch.setattr(ticket_status_service, "check_ticket", tracker)

    async def attempt(actor: Any) -> None:
        async with db_factory() as session:
            if write == "status":
                await vulns.update_vulnerability_status(
                    session,
                    finding_id=vid,
                    actor=actor,
                    target_status="analyzing",
                    if_match=None,
                )
            elif write == "assignment":
                await vulns.update_finding_assignment(
                    session,
                    finding_id=vid,
                    actor=actor,
                    changes={"ticket_key": "SEC-9"},
                    if_match=None,
                )
            elif write == "bulk":
                await vulns.bulk_transition_status(
                    session,
                    project_id=world.project.id,
                    actor=actor,
                    finding_ids=[vid],
                    target_status="analyzing",
                )
            else:
                await ticket_status_service.refresh_ticket_status(
                    session, finding_id=vid, actor=actor
                )

    forbidden = (
        ticket_status_service.TicketForbidden if write == "ticket" else vulns.VulnerabilityForbidden
    )
    with pytest.raises(forbidden):
        await attempt(viewer)
    member_error: Any = (
        ticket_status_service.TicketProjectArchived
        if write == "ticket"
        else vulns.VulnerabilityProjectArchived
    )
    with pytest.raises(member_error):
        await attempt(world.actor)


# ---------------------------------------------------------------------------
# Two-person approvals of SCA findings on a cut-over pair (unit 2b-08c)
# ---------------------------------------------------------------------------
#
# The approval routes' 409s on an SCA finding (every pair reads the finding
# layer since stage 2b-17): an archived project (a request by the scan row's
# id, which the server resolves to the identity row, and the approval of a
# request opened before the archive), a request already open on the finding,
# and on the stage 2a request of a package finding the row level secondary
# source. A stranger hears 404, a viewer of the group (a developer elsewhere)
# 403, a developer asking for a Team Admin's target 403, a developer deciding
# 403 and the asker deciding 403, before any of them.

_APPROVAL_CUT_STATES = [
    ("sca_request", "archived", "ApprovalSubjectState"),
    ("sca_request", "request_open", "ApprovalAlreadyOpen"),
    ("decision", "archived", "ApprovalSubjectState"),
    ("finding_request", "upload_row", "ApprovalSecondarySource"),
]


@pytest.mark.parametrize(("step", "state", "member_error"), _APPROVAL_CUT_STATES)
async def test_sca_approvals_on_a_cut_over_pair_hide_the_state_from_strangers(
    sync_session: Any,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    step: str,
    state: str,
    member_error: str,
) -> None:
    import sqlalchemy as sa

    from models import GatePolicy, Membership, Project, TransitionApproval, User
    from services import finding_approval_service as approvals
    from services import transition_approval_service as sca
    from services import vulnerability_service as vulns
    from tests._helpers import principal_for
    from tests.integration._sca_verdict_world import AXIOS, LODASH, World, keys_of

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    world = World(sync_session)
    scan_id = world.scan(ref="main")
    rows = world.persist(scan_id)
    identities = world.link(rows)
    key = keys_of(rows, AXIOS)[0] if step != "finding_request" else keys_of(rows, LODASH)[0]
    vid, fid = rows[key], identities[key]
    world.cut_over()
    world.set_finding(fid, status="new", verdict_status="analyzing")
    world.s.add(
        GatePolicy(
            organization_id=world.group.organization_id,
            team_id=None,
            approval_required_statuses=["not_affected", "suppressed"],
        )
    )
    users = {}
    for name, role in (("admin", "group_admin"), ("asker", "group_admin"), ("viewer", "viewer")):
        user = User(
            email=f"{name}-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name=name
        )
        world.s.add(user)
        world.s.flush()
        world.s.add(Membership(user_id=user.id, team_id=world.group.id, role=role))
        users[name] = user
    world.s.commit()
    actors = {
        "stranger": principal_for(world.stranger),
        # Highest role developer (elsewhere), so the route floor passes.
        "viewer": principal_for(users["viewer"], team_ids=[world.group.id], role="developer"),
        "developer": world.actor,
        "asker": principal_for(users["asker"], team_ids=[world.group.id], role="group_admin"),
        "admin": principal_for(users["admin"], team_ids=[world.group.id], role="group_admin"),
    }
    old_request = None
    if state == "request_open" or step == "decision":
        async with db_factory() as s:
            old_request = await sca.open_request(
                s,
                actors["asker"],
                security_finding_id=fid,
                team_id=world.group.id,
                target_status="not_affected",
                justification="the vulnerable path is never reached",
                caller_subject=f"finding {vid}",
            )
    if state == "upload_row":
        world.set_finding(fid, observed_by=["sarif"])
    if state == "archived":
        world.s.execute(
            sa.update(Project)
            .where(Project.id == world.project.id)
            .values(archived_at=sa.func.now())
        )
        world.s.commit()

    async def attempt(name: str, target: str = "not_affected") -> None:
        async with db_factory() as session:
            if step == "sca_request":
                await approvals.request_approval(
                    session,
                    actors[name],
                    kind="sca_finding",
                    subject_id=vid,
                    target_status=target,
                    justification="the vulnerable path is never reached",
                )
            elif step == "finding_request":
                await approvals.request_approval(
                    session,
                    actors[name],
                    kind="security_finding",
                    subject_id=fid,
                    target_status=target,
                    justification="the vulnerable path is never reached",
                )
            else:
                assert old_request is not None
                await approvals.decide_approval(
                    session, actors[name], approval_id=old_request.id, approve=True, note=None
                )

    with pytest.raises(sca.ApprovalNotFound):
        await attempt("stranger")
    with pytest.raises(sca.ApprovalForbidden):
        await attempt("viewer")
    if step == "decision":
        with pytest.raises(sca.ApprovalForbidden):
            await attempt("developer")
        with pytest.raises(sca.ApprovalSelfDecision):
            await attempt("asker")
        member = "admin"
    else:
        with pytest.raises(vulns.VulnerabilityForbidden):
            await attempt("developer", target="suppressed")
        member = "developer"
    with pytest.raises(getattr(approvals, member_error, None) or getattr(sca, member_error)):
        await attempt(member)

    # Nothing was written by any of them.
    world.s.expire_all()
    pending = world.s.execute(
        sa.select(TransitionApproval.id, TransitionApproval.state).where(
            TransitionApproval.security_finding_id == fid
        )
    ).all()
    expected = [] if old_request is None else [(old_request.id, "pending")]
    assert [tuple(r) for r in pending] == expected


# ---------------------------------------------------------------------------
# service project links (stage 3, unit 3-05)
# ---------------------------------------------------------------------------

_LINK_STATES = ("other_org", "other_subtree", "archived", "already_linked")
_LINK_ROLES = ("stranger", "outsider", "viewer", "developer", "admin", "admin_both")


def _expected_link_error(state: str, role: str) -> tuple[str, str | None]:
    """(exception name, conflict type) a caller gets; the conflict only for
    the admin, after every visibility and grade check passed."""
    if role in ("stranger", "outsider"):
        return "ServiceNotFound", None
    if state in ("other_org", "other_subtree"):
        return "ServiceProjectNotFound", None
    if role in ("viewer", "developer"):
        return "ServiceForbidden", None
    kind = {"archived": "archived", "already_linked": "already-linked"}[state]
    return "ServiceConflict", kind


@pytest.mark.parametrize("state", _LINK_STATES)
@pytest.mark.parametrize("role", _LINK_ROLES)
async def test_service_link_answers_visibility_then_grade_then_state(
    db_session: AsyncSession, state: str, role: str
) -> None:
    from services import service_catalog as catalog

    org = await make_organization(db_session)
    owner = await make_team(db_session, organization=org)
    child = await make_team(db_session, organization=org, parent=owner)
    sibling = await make_team(db_session, organization=org)
    other_org = await make_organization(db_session)
    other_group = await make_team(db_session, organization=other_org)
    project = {
        "other_org": lambda: make_project(db_session, team=other_group),
        "other_subtree": lambda: make_project(db_session, team=sibling),
        "archived": lambda: make_project(db_session, team=child, archived=True),
        "already_linked": lambda: make_project(db_session, team=child),
    }[state]
    target = await project()
    memberships = {
        "stranger": [(other_group, "group_admin")],
        "outsider": [(sibling, "group_admin")],
        "viewer": [(owner, "viewer")],
        "developer": [(owner, "developer")],
        "admin": [(owner, "group_admin")],
        # Reads the sibling's project too, so only the tree check stops it.
        "admin_both": [(owner, "group_admin"), (sibling, "viewer"), (other_group, "viewer")],
    }[role]
    user = await make_user(db_session)
    for group, grade in memberships:
        await make_membership(db_session, user=user, team=group, role=grade)
    actor = await principal_loaded_from_db(db_session, user=user)
    # A stored user: under the default approval setting the write path reads
    # the caller again from the database.
    root = await principal_loaded_from_db(
        db_session, user=await make_user(db_session, is_superuser=True)
    )
    view = await catalog.create_service(
        db_session,
        root,
        owner_group_id=owner.id,
        name=f"svc-{uuid.uuid4().hex[:8]}",
        owner_team=None,
        exposure="unknown",
        environment="unknown",
        data_classification="unknown",
    )
    # A refused write rolls the session back and expires these rows.
    service_id, target_id = view.service.id, target.id
    if state == "already_linked":
        await catalog.link_project(db_session, root, service_id, target_id)

    name, kind = _expected_link_error(state, role)
    with pytest.raises(catalog.ServiceCatalogError) as caught:
        await catalog.link_project(db_session, actor, service_id, target_id)
    assert type(caught.value).__name__ == name, caught.value
    if kind is not None:
        assert caught.value.type_.endswith(f"service-project-{kind}")

    # Nothing was written by the refused request.
    from models.service import ServiceProject

    links = (
        (
            await db_session.execute(
                sa_select(ServiceProject.project_id).where(ServiceProject.service_id == service_id)
            )
        )
        .scalars()
        .all()
    )
    assert list(links) == ([target_id] if state == "already_linked" else [])


_UNLINK_STATES = ("missing", "stale_subtree", "stale_org", "linked")


def _expected_unlink_error(state: str, role: str) -> str | None:
    """The grade is checked before the link is looked up, so 403 says nothing
    about which links exist; a stale link is the same 404 as a missing one."""
    if role in ("stranger", "outsider"):
        return "ServiceNotFound"
    if role in ("viewer", "developer"):
        return "ServiceForbidden"
    if state == "linked":
        return None
    return "ServiceProjectNotFound"


@pytest.mark.parametrize("state", _UNLINK_STATES)
@pytest.mark.parametrize("role", _LINK_ROLES)
async def test_service_unlink_answers_visibility_then_grade_then_link(
    db_session: AsyncSession, state: str, role: str
) -> None:
    from sqlalchemy import update as sa_update

    from models import Project
    from models.service import ServiceProject
    from services import service_catalog as catalog

    org = await make_organization(db_session)
    owner = await make_team(db_session, organization=org)
    child = await make_team(db_session, organization=org, parent=owner)
    sibling = await make_team(db_session, organization=org)
    other_org = await make_organization(db_session)
    other_group = await make_team(db_session, organization=other_org)
    # Below the owner group by path, in another organization.
    foreign = await make_team(db_session, organization=other_org, parent=owner)
    target = await make_project(db_session, team=child)
    memberships = {
        "stranger": [(other_group, "group_admin")],
        "outsider": [(sibling, "group_admin")],
        "viewer": [(owner, "viewer")],
        "developer": [(owner, "developer")],
        "admin": [(owner, "group_admin")],
        # Reads the project wherever it went, so only the tree check stops it.
        "admin_both": [(owner, "group_admin"), (sibling, "viewer"), (foreign, "viewer")],
    }[role]
    user = await make_user(db_session)
    for group, grade in memberships:
        await make_membership(db_session, user=user, team=group, role=grade)
    actor = await principal_loaded_from_db(db_session, user=user)
    # A stored user: under the default approval setting the write path reads
    # the caller again from the database.
    root = await principal_loaded_from_db(
        db_session, user=await make_user(db_session, is_superuser=True)
    )
    view = await catalog.create_service(
        db_session,
        root,
        owner_group_id=owner.id,
        name=f"svc-{uuid.uuid4().hex[:8]}",
        owner_team=None,
        exposure="unknown",
        environment="unknown",
        data_classification="unknown",
    )
    service_id, target_id = view.service.id, target.id
    if state != "missing":
        await catalog.link_project(db_session, root, service_id, target_id)
    moved_to = {"stale_subtree": sibling.id, "stale_org": foreign.id}.get(state)
    if moved_to is not None:
        # The link row stays; the project is no longer in the owner's tree.
        await db_session.execute(
            sa_update(Project).where(Project.id == target_id).values(group_id=moved_to)
        )
        await db_session.commit()

    expected = _expected_unlink_error(state, role)
    if expected is None:
        await catalog.unlink_project(db_session, actor, service_id, target_id)
    else:
        with pytest.raises(catalog.ServiceCatalogError) as caught:
            await catalog.unlink_project(db_session, actor, service_id, target_id)
        assert type(caught.value).__name__ == expected, caught.value

    links = (
        (
            await db_session.execute(
                sa_select(ServiceProject.project_id).where(ServiceProject.service_id == service_id)
            )
        )
        .scalars()
        .all()
    )
    kept = state != "missing" and expected is not None
    assert list(links) == ([target_id] if kept else [])


# ---------------------------------------------------------------------------
# finding tier per service (stage 3, unit 3-07) × hidden service, project in
# another subtree, project in another organization, archived project
# ---------------------------------------------------------------------------

_SERVICE_TIER_STATES = ("visible", "hidden_service", "other_subtree", "other_org", "archived")


@pytest.mark.parametrize("state", _SERVICE_TIER_STATES)
async def test_service_tiers_name_only_services_the_reader_can_see(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """No 409 here, but a probe all the same: a finding's tier for a service
    must not name a service the caller cannot see, nor one whose link went
    stale (the project left the owner group's tree or organization, or was
    archived). A
    stranger gets the hidden project before any of it."""
    from datetime import UTC, datetime

    from sqlalchemy import update as sa_update

    from models import Project, SecurityFinding
    from services import security_finding_read_service as reads
    from services import service_catalog as catalog
    from services.finding_priority import PriorityInputs, compute_priority
    from services.finding_priority_store import encode_priority_key
    from services.security_check_project_access import VIEW_MIN_ROLE, authorize_project
    from services.security_check_project_errors import ProjectNotVisible

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    # Reading is the subject: under the default this link, which lowers the
    # project's tier, would wait for approval and there would be no link.
    org = await make_organization(db_session, policy_change_approval="off")
    owner = await make_team(db_session, organization=org)
    child = await make_team(db_session, organization=org, parent=owner)
    sibling = await make_team(db_session, organization=org)
    other_org = await make_organization(db_session)
    other_group = await make_team(db_session, organization=other_org)
    # Below the owner group by path, in another organization.
    foreign = await make_team(db_session, organization=other_org, parent=owner)
    project = await make_project(db_session, team=child)
    # A stored user: under the default approval setting the write path reads
    # the caller again from the database.
    root = await principal_loaded_from_db(
        db_session, user=await make_user(db_session, is_superuser=True)
    )
    view = await catalog.create_service(
        db_session,
        root,
        owner_group_id=owner.id,
        name=f"svc-{uuid.uuid4().hex[:8]}",
        owner_team=None,
        exposure="internal",
        environment="non_production",
        data_classification="unknown",
    )
    service_id, project_id = view.service.id, project.id
    await catalog.link_project(db_session, root, service_id, project_id)
    stored = compute_priority(PriorityInputs(check_type="sast", severity="high"))
    now = datetime.now(tz=UTC)
    db_session.add(
        SecurityFinding(
            project_id=project_id,
            check_type="sast",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="semgrep",
            rule_id="rule",
            fingerprint_basis="tool",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
            status="new",
            priority_tier=stored.tier,
            priority_key=encode_priority_key(stored),
            priority_reasons=list(stored.reasons),
            priority_model=stored.model,
            priority_computed_at=now,
        )
    )
    await db_session.commit()
    moved_to = {"other_subtree": sibling.id, "other_org": foreign.id}.get(state)
    if moved_to is not None:
        # The link row stays; the project is no longer in the owner's tree.
        await db_session.execute(
            sa_update(Project).where(Project.id == project_id).values(group_id=moved_to)
        )
        await db_session.commit()
    if state == "archived":
        # The link row stays; an archived project no longer counts.
        await db_session.execute(
            sa_update(Project).where(Project.id == project_id).values(archived_at=now)
        )
        await db_session.commit()
    reads_from = {
        "visible": [(owner, "viewer")],
        "hidden_service": [(child, "developer")],
        "other_subtree": [(owner, "viewer"), (sibling, "viewer")],
        "other_org": [(owner, "viewer"), (foreign, "viewer")],
        "archived": [(owner, "viewer")],
    }[state]
    reader, stranger = await make_user(db_session), await make_user(db_session)
    for group, grade in reads_from:
        await make_membership(db_session, user=reader, team=group, role=grade)
    await make_membership(db_session, user=stranger, team=other_group, role="group_admin")

    outsider = await principal_loaded_from_db(db_session, user=stranger)
    with pytest.raises(ProjectNotVisible):
        await authorize_project(db_session, outsider, project_id, minimum_role=VIEW_MIN_ROLE)

    actor = await principal_loaded_from_db(db_session, user=reader)
    await authorize_project(db_session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
    page = await reads.list_findings(
        db_session, actor, project_id, filters=reads.FindingFilters(), sort="priority"
    )
    [item] = page.items
    assert item.priority_tier == "high"
    named = [(s.service_id, s.priority_tier) for s in item.service_priorities or []]
    # The control: the one state with a visible, current link names it.
    assert named == ([(service_id, "medium")] if state == "visible" else []), state


# ---------------------------------------------------------------------------
# policy change requests (unit 4-03) × decided, expired, revision, no applier
# ---------------------------------------------------------------------------

_CR_STATES = ("decided", "expired", "revision_conflict", "no_applier")


async def _change_request_in_state(db_session: AsyncSession, state: str) -> tuple[Any, Any]:
    """A world and a change request in ``state`` (see ``_CR_STATES``)."""
    from services import change_request_service as crs
    from tests._change_requests import bump_revision, make_due, open_request, principal, seed_world

    world = await seed_world(db_session)
    kind = "service_attribute"
    row = await open_request(db_session, world, target_kind=kind)
    if state == "decided":
        approver = await principal(db_session, world.approver)
        await crs.decide_request(db_session, approver, row.id, approve=False)
    elif state == "expired":
        await make_due(db_session, row.id)
    elif state == "revision_conflict":
        await bump_revision(db_session, world.org.id)
    return world, row


@pytest.mark.parametrize("state", _CR_STATES)
async def test_change_request_decision_answers_permission_before_state(
    db_session: AsyncSession, state: str
) -> None:
    from services import change_request_service as crs
    from tests._change_requests import principal, registered, unregistered

    world, row = await _change_request_in_state(db_session, state)
    state_error = {
        "decided": crs.ChangeRequestClosed,
        "expired": crs.ChangeRequestExpired,
        "revision_conflict": crs.ChangeRequestRevisionConflict,
        "no_applier": crs.ChangeRequestApplyUnavailable,
    }[state]
    expected = {
        "sibling_admin": crs.ChangeRequestNotFound,
        "other_org_admin": crs.ChangeRequestNotFound,
        "viewer": crs.ChangeRequestForbidden,
        "developer": crs.ChangeRequestForbidden,
        "requester": crs.ChangeRequestSelfDecision,
        # The control: a decider who may act meets the state.
        "approver": state_error,
    }
    kinds = () if state == "no_applier" else ("service_attribute",)
    without = unregistered("service_attribute") if state == "no_applier" else nullcontext()
    with without, registered(*kinds) as applier:
        for person, error in expected.items():
            actor = await principal(db_session, getattr(world, person))
            with pytest.raises(crs.ChangeRequestError) as raised:
                await crs.decide_request(db_session, actor, row.id, approve=True)
            assert type(raised.value) is error, (person, state, type(raised.value))
    assert applier.calls == []


@pytest.mark.parametrize("state", ("decided", "expired"))
async def test_change_request_cancel_answers_permission_before_state(
    db_session: AsyncSession, state: str
) -> None:
    from services import change_request_service as crs
    from tests._change_requests import principal

    world, row = await _change_request_in_state(db_session, state)
    expected = {
        "sibling_admin": crs.ChangeRequestNotFound,
        "other_org_admin": crs.ChangeRequestNotFound,
        "approver": crs.ChangeRequestNotRequester,
        "viewer": crs.ChangeRequestNotRequester,
        "requester": crs.ChangeRequestClosed if state == "decided" else crs.ChangeRequestExpired,
    }
    for person, error in expected.items():
        actor = await principal(db_session, getattr(world, person))
        with pytest.raises(crs.ChangeRequestError) as raised:
            await crs.cancel_request(db_session, actor, row.id)
        assert type(raised.value) is error, (person, state, type(raised.value))


# ---------------------------------------------------------------------------
# service attribute writes (D3-9) × request open, requests off, mixed change
# ---------------------------------------------------------------------------

_SA_STATES = ("already_open", "requests_off", "mixed")


async def _service_attribute_world(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, Any, uuid.UUID]:
    """A policy world under the default (``loosening_only``) with a service owned by
    ``child`` (internet, production) and a root administrator who is a
    viewer of ``child``."""
    from services import service_catalog as catalog
    from tests._check_policies import assert_default_mode, principal, seed_policy_world

    monkeypatch.setenv("SERVICES_ENABLED", "true")
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    world = await seed_policy_world(db_session)
    mixed = await make_user(db_session)
    await make_membership(db_session, user=mixed, team=world.root, role="group_admin")
    await make_membership(db_session, user=mixed, team=world.child, role="viewer")
    view = await catalog.create_service(
        db_session,
        await principal(db_session, world.child_admin),
        owner_group_id=world.child.id,
        name=f"svc-{uuid.uuid4().hex[:8]}",
        owner_team=None,
        exposure="internet",
        environment="production",
        data_classification="unknown",
    )
    await assert_default_mode(db_session, world.org.id)
    return world, mixed, view.service.id


@pytest.mark.parametrize("state", _SA_STATES)
async def test_service_attribute_write_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from services import change_request_service as crs
    from services import service_catalog as catalog
    from services.check_policy_service import CheckPolicyRequestsDisabled
    from services.service_attribute_changes import ServiceAttributeChangeAlone
    from tests._check_policies import principal

    world, mixed, service_id = await _service_attribute_world(db_session, monkeypatch)
    changes: dict[str, Any] = {"exposure": "internal"}
    if state == "already_open":
        await catalog.update_service(
            db_session,
            await principal(db_session, world.child_admin2),
            service_id,
            changes={"environment": "non_production"},
        )
    elif state == "requests_off":
        monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    else:
        changes["name"] = "renamed"
    state_error = {
        "already_open": crs.ChangeRequestAlreadyOpen,
        "requests_off": CheckPolicyRequestsDisabled,
        "mixed": ServiceAttributeChangeAlone,
    }[state]
    expected: dict[str, Any] = {
        "outsider": catalog.ServiceNotFound,
        "sibling_admin": catalog.ServiceNotFound,
        "viewer": catalog.ServiceForbidden,
        "developer": catalog.ServiceForbidden,
        # A parent's administrator who is a direct viewer of the child.
        "mixed": catalog.ServiceForbidden,
        # The control: an administrator who may write meets the state.
        "child_admin": state_error,
    }
    # Principals first: a rollback below expires the seeded rows.
    actors = {
        person: await principal(db_session, mixed if person == "mixed" else getattr(world, person))
        for person in expected
    }
    for person, error in expected.items():
        with pytest.raises(Exception) as raised:
            await catalog.update_service(db_session, actors[person], service_id, changes=changes)
        assert type(raised.value) is error, (person, state, type(raised.value))
        await db_session.rollback()


async def test_service_attribute_decision_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A decided request's next decision meets ``already_closed`` only for a
    decider who may act; everyone else is answered by permission first. A
    parent's administrator decides through the cascade, unless they are a
    direct viewer of the owner group (nearest membership)."""
    from services import change_request_service as crs
    from services import service_catalog as catalog
    from tests._check_policies import principal

    world, mixed, service_id = await _service_attribute_world(db_session, monkeypatch)
    result = await catalog.update_service(
        db_session,
        await principal(db_session, world.child_admin),
        service_id,
        changes={"exposure": "internal"},
    )
    request = result.change_request  # type: ignore[union-attr]
    assert request is not None
    expected: dict[str, Any] = {
        "outsider": crs.ChangeRequestNotFound,
        "sibling_admin": crs.ChangeRequestNotFound,
        "viewer": crs.ChangeRequestForbidden,
        "developer": crs.ChangeRequestForbidden,
        "mixed": crs.ChangeRequestForbidden,
        "child_admin": crs.ChangeRequestSelfDecision,
    }

    people = {**expected, "root_admin": None, "child_admin2": None}
    # Principals first: a rollback below expires the seeded rows.
    actors = {
        person: await principal(db_session, mixed if person == "mixed" else getattr(world, person))
        for person in people
    }
    request_id = request.id

    async def refusals(closed: bool) -> None:
        for person, error in expected.items():
            with pytest.raises(crs.ChangeRequestError) as raised:
                await crs.decide_request(db_session, actors[person], request_id, approve=True)
            assert type(raised.value) is error, (person, closed, type(raised.value))
            await db_session.rollback()

    await refusals(closed=False)
    applied = await crs.decide_request(db_session, actors["root_admin"], request_id, approve=True)
    assert applied.state == "applied"
    await refusals(closed=True)
    with pytest.raises(crs.ChangeRequestClosed):
        await crs.decide_request(db_session, actors["child_admin2"], request_id, approve=True)


# ---------------------------------------------------------------------------
# check policy writes (unit 4-05a) × not set, request open, requests off
# ---------------------------------------------------------------------------

_CP_STATES = ("not_set", "already_open", "requests_off")


async def _check_policy_in_state(
    db_session: AsyncSession, state: str, monkeypatch: pytest.MonkeyPatch
) -> Any:
    """A world whose next group write (by ``_CP_WRITE``) meets ``state``."""
    from services import check_policy_service as cps
    from tests._check_policies import (
        assert_default_mode,
        principal,
        put_row,
        seed_policy_world,
    )

    world = await seed_policy_world(db_session)
    await assert_default_mode(db_session, world.org.id)
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    if state in ("already_open", "requests_off"):
        await put_row(db_session, world.org.id, world.child.id, "sast", enforcement_mode="block")
        # warn, not block: a block floor would hide the group's loosening.
        await put_row(db_session, world.org.id, None, "sast", enforcement_mode="warn")
    if state == "already_open":
        await cps.write_group_policy(
            db_session,
            await principal(db_session, world.child_admin2),
            group_id=world.child.id,
            check_type="sast",
            values={"enforcement_mode": "observe"},
        )
        await cps.write_organization_policy(
            db_session,
            await principal(db_session, world.super_admin2),
            organization_id=world.org.id,
            check_type="sast",
            values={"enforcement_mode": "observe"},
        )
    if state == "requests_off":
        monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    return world


def _cp_state_error(state: str) -> Any:
    from services import change_request_service as crs
    from services import check_policy_service as cps

    return {
        "not_set": cps.CheckPolicyNotSet,
        "already_open": crs.ChangeRequestAlreadyOpen,
        "requests_off": cps.CheckPolicyRequestsDisabled,
    }[state]


@pytest.mark.parametrize("state", _CP_STATES)
async def test_check_policy_group_write_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from services import check_policy_service as cps
    from tests._check_policies import principal, stored_row

    world = await _check_policy_in_state(db_session, state, monkeypatch)
    values = None if state == "not_set" else {"enforcement_mode": "observe"}
    expected = {
        "outsider": cps.CheckPolicyNotFound,
        "sibling_admin": cps.CheckPolicyNotFound,
        "viewer": cps.CheckPolicyForbidden,
        "developer": cps.CheckPolicyForbidden,
        # The control: an administrator who may write meets the state.
        "child_admin": _cp_state_error(state),
    }
    org_id, child_id = world.org.id, world.child.id
    before = await stored_row(db_session, org_id, child_id, "sast")
    for person, error in expected.items():
        actor = await principal(db_session, getattr(world, person))
        with pytest.raises(Exception) as raised:
            await cps.write_group_policy(
                db_session, actor, group_id=world.child.id, check_type="sast", values=values
            )
        assert type(raised.value) is error, (person, state, type(raised.value))
    assert await stored_row(db_session, org_id, child_id, "sast") == before


@pytest.mark.parametrize("state", _CP_STATES)
async def test_check_policy_organization_write_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from services import check_policy_service as cps
    from tests._check_policies import principal, stored_row

    world = await _check_policy_in_state(db_session, state, monkeypatch)
    values = None if state == "not_set" else {"enforcement_mode": "observe"}
    expected = {
        "outsider": cps.CheckPolicyNotFound,
        "root_admin": cps.CheckPolicyNotSuperAdmin,
        "viewer": cps.CheckPolicyNotSuperAdmin,
        "super_admin": _cp_state_error(state),
    }
    org_id = world.org.id
    before = await stored_row(db_session, org_id, None, "sast")
    for person, error in expected.items():
        actor = await principal(db_session, getattr(world, person))
        with pytest.raises(Exception) as raised:
            await cps.write_organization_policy(
                db_session, actor, organization_id=world.org.id, check_type="sast", values=values
            )
        assert type(raised.value) is error, (person, state, type(raised.value))
    assert await stored_row(db_session, org_id, None, "sast") == before


@pytest.mark.parametrize("state", ("already_open", "requests_off"))
async def test_check_policy_settings_write_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from services import check_policy_service as cps
    from tests._check_policies import principal, seed_policy_world, set_mode

    world = await seed_policy_world(db_session)
    await set_mode(db_session, world.org.id, "all")
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    if state == "already_open":
        await cps.write_settings(
            db_session,
            await principal(db_session, world.super_admin2),
            organization_id=world.org.id,
            changes={"policy_change_approval": "off"},
        )
    else:
        monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    expected = {
        "outsider": cps.CheckPolicyNotFound,
        "root_admin": cps.CheckPolicyNotSuperAdmin,
        "super_admin": _cp_state_error(state),
    }
    for person, error in expected.items():
        actor = await principal(db_session, getattr(world, person))
        with pytest.raises(Exception) as raised:
            await cps.write_settings(
                db_session,
                actor,
                organization_id=world.org.id,
                changes={"policy_change_approval": "loosening_only"},
            )
        assert type(raised.value) is error, (person, state, type(raised.value))


# ---------------------------------------------------------------------------
# existing policy writes behind change requests (unit 4-05b) × request open,
# requests off
# ---------------------------------------------------------------------------

_EPW_STATES = ("already_open", "requests_off")


async def _existing_writes_world(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> SimpleNamespace:
    """The 4-05a world under the default (``loosening_only``), ``sast`` floored to block,
    a root administrator who is a viewer of ``child``, a strict root gate
    policy row and an API key that may be a baseline key of ``p_grand``."""
    from models import GatePolicy
    from services.api_key_service import issue_api_key
    from tests._check_policies import assert_default_mode, put_row, seed_policy_world

    world = await seed_policy_world(db_session)
    await assert_default_mode(db_session, world.org.id)
    await put_row(db_session, world.org.id, None, "sast", enforcement_mode="block")
    mixed = await make_user(db_session)
    await make_membership(db_session, user=mixed, team=world.root, role="group_admin")
    await make_membership(db_session, user=mixed, team=world.child, role="viewer")
    db_session.add(
        GatePolicy(organization_id=world.org.id, team_id=world.root.id, epss_threshold=0.3)
    )
    await db_session.commit()
    issuer = CurrentUser(
        id=world.child_admin.id,
        email=world.child_admin.email,
        role="super_admin",
        is_superuser=True,
    )
    key, _plain = await issue_api_key(
        db_session,
        issuer,
        name="ci",
        scope="project",
        team_id=None,
        project_id=world.p_grand.id,
        permission_breadth="read_write",
    )
    people = {
        name: getattr(world, name)
        for name in (
            "outsider",
            "sibling_admin",
            "viewer",
            "developer",
            "child_admin",
            "child_admin2",
            "root_admin",
            "super_admin",
        )
    }
    people["root_admin_child_viewer"] = mixed
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    return SimpleNamespace(world=world, people=people, key_id=key.id)


async def _open_or_switch_off(
    db_session: AsyncSession,
    state: str,
    monkeypatch: pytest.MonkeyPatch,
    opener: Any,
    write: Any,
) -> None:
    """``already_open``: ``opener`` makes the loosening write once (a request
    opens). ``requests_off``: change requests are switched off."""
    from tests._check_policies import principal

    if state == "already_open":
        result = await write(await principal(db_session, opener))
        assert getattr(result, "outcome", None) == "requested", result
    else:
        monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")


def _epw_state_error(state: str) -> Any:
    from services import change_request_service as crs
    from services import check_policy_service as cps

    return {
        "already_open": crs.ChangeRequestAlreadyOpen,
        "requests_off": cps.CheckPolicyRequestsDisabled,
    }[state]


@pytest.mark.parametrize("operation", ("put", "delete"))
@pytest.mark.parametrize("state", _EPW_STATES)
async def test_gate_policy_write_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str, operation: str
) -> None:
    """A root row write that loosens. A root administrator who is a viewer of
    the child it changes is refused (403 ``not_group_admin``) before the
    request state, like anybody who may not write the row at all."""
    from schemas.gate_policy import GatePolicyUpsertIn
    from services import check_policy_service as cps
    from services import gate_policy_service as gps
    from tests._check_policies import principal

    x = await _existing_writes_world(db_session, monkeypatch)
    world = x.world

    async def write(actor: Any) -> Any:
        if operation == "put":
            return await gps.upsert_team_policy(
                db_session,
                actor,
                team_id=world.root.id,
                payload=GatePolicyUpsertIn(malicious_blocks=False),
            )
        return await gps.delete_team_policy(db_session, actor, team_id=world.root.id)

    await _open_or_switch_off(db_session, state, monkeypatch, world.root_admin, write)
    expected = {
        "outsider": gps.GatePolicyForbidden,
        "sibling_admin": gps.GatePolicyForbidden,
        "viewer": gps.GatePolicyForbidden,
        "root_admin_child_viewer": cps.CheckPolicyForbidden,
        # The control: somebody who administers every group it changes.
        "super_admin": _epw_state_error(state),
    }
    for person, error in expected.items():
        actor = await principal(db_session, x.people[person])
        with pytest.raises(Exception) as raised:
            await write(actor)
        assert type(raised.value) is error, (person, state, type(raised.value))


@pytest.mark.parametrize("path", ("declare", "designate", "revoke"))
@pytest.mark.parametrize("state", _EPW_STATES)
async def test_project_policy_write_answers_permission_before_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str, path: str
) -> None:
    """A loosening write on ``p_grand``'s blocking gate, the way the route
    makes it (``authorize_project`` then the service). A root administrator
    who is a viewer of the child is a viewer of the project."""
    from models import ProjectSecurityCheckBaselineKey
    from schemas.security_check_read import (
        BaselineKeyCreate,
        SecurityCheckSettingUpdate,
    )
    from services import security_check_baseline_service as baseline
    from services import security_check_settings_service as settings
    from services.security_check_project_access import MANAGE_MIN_ROLE, authorize_project
    from services.security_check_project_errors import ProjectNotVisible, RoleInsufficient
    from tests._check_policies import principal

    x = await _existing_writes_world(db_session, monkeypatch)
    world = x.world
    designation_id = uuid.uuid4()
    if path == "revoke":
        db_session.add(
            ProjectSecurityCheckBaselineKey(
                id=designation_id,
                project_id=world.p_grand.id,
                check_type="sast",
                api_key_id=x.key_id,
                declared_default_branch=True,
                declared_full_scope=True,
                declared_unfiltered=True,
                key_kind="group_admin_issued",
            )
        )
        await db_session.commit()

    async def write(actor: Any) -> Any:
        access = await authorize_project(
            db_session, actor, world.p_grand.id, minimum_role=MANAGE_MIN_ROLE
        )
        if path == "declare":
            return await settings.set_applicability(
                db_session,
                actor,
                access.project,
                "sast",
                SecurityCheckSettingUpdate(not_applicable=True, reason="no code"),
            )
        if path == "designate":
            return await baseline.designate(
                db_session,
                actor,
                access.project,
                "sast",
                BaselineKeyCreate(
                    api_key_id=x.key_id,
                    declared_default_branch=True,
                    declared_full_scope=True,
                    declared_unfiltered=True,
                ),
            )
        return await baseline.revoke_designation(
            db_session, actor, access.project, "sast", designation_id, note="rotated"
        )

    await _open_or_switch_off(db_session, state, monkeypatch, world.child_admin2, write)
    expected = {
        "outsider": ProjectNotVisible,
        "sibling_admin": ProjectNotVisible,
        "viewer": RoleInsufficient,
        "developer": RoleInsufficient,
        "root_admin_child_viewer": RoleInsufficient,
        "child_admin": _epw_state_error(state),
    }
    for person, error in expected.items():
        actor = await principal(db_session, x.people[person])
        with pytest.raises(Exception) as raised:
            await write(actor)
        assert type(raised.value) is error, (person, state, type(raised.value))


@pytest.mark.parametrize("if_match", ("0", "stale-but-well-formed"))
async def test_gate_policy_reach_is_answered_before_the_precondition(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, if_match: str
) -> None:
    """Outside ``off`` a root row write reaches the child. A root
    administrator who views the child is refused (403 ``not_group_admin``)
    whatever tag they send; only the control, who administers every group the
    write changes, learns that the tag is stale (409)."""
    from schemas.gate_policy import GatePolicyUpsertIn
    from services import check_policy_service as cps
    from services import gate_policy_service as gps
    from tests._check_policies import principal

    x = await _existing_writes_world(db_session, monkeypatch)
    world = x.world
    expected = {
        "root_admin_child_viewer": cps.CheckPolicyForbidden,
        "root_admin": gps.GatePolicyConflict,
    }
    for person, error in expected.items():
        actor = await principal(db_session, x.people[person])
        with pytest.raises(Exception) as raised:
            await gps.upsert_team_policy(
                db_session,
                actor,
                team_id=world.root.id,
                payload=GatePolicyUpsertIn(epss_threshold=0.9),
                precondition=WritePrecondition(if_match=(if_match,)),
            )
        assert type(raised.value) is error, (person, type(raised.value))


# ---------------------------------------------------------------------------
# service link suggestions x reported service (unit 3-09)
# ---------------------------------------------------------------------------

_SUGGESTION_STATES = ("reported", "not_reported")


def _expected_suggestion_error(role: str) -> str | None:
    """Visibility, then grade, and only then the reports: a 404 or 403 is the
    same whether a project of the tree reported the service or not."""
    if role in ("stranger", "outsider"):
        return "ServiceNotFound"
    if role in ("viewer", "developer"):
        return "ServiceForbidden"
    return None


@pytest.mark.parametrize("state", _SUGGESTION_STATES)
@pytest.mark.parametrize("role", _LINK_ROLES)
async def test_service_link_suggestions_answer_visibility_then_grade(
    db_session: AsyncSession, state: str, role: str
) -> None:
    from models import SecurityCheckRun
    from services import service_catalog as catalog
    from services import service_link_suggestions as suggestions

    org = await make_organization(db_session)
    owner = await make_team(db_session, organization=org)
    child = await make_team(db_session, organization=org, parent=owner)
    sibling = await make_team(db_session, organization=org)
    other_org = await make_organization(db_session)
    other_group = await make_team(db_session, organization=other_org)
    project = await make_project(db_session, team=child)
    memberships = {
        "stranger": [(other_group, "group_admin")],
        "outsider": [(sibling, "group_admin")],
        "viewer": [(owner, "viewer")],
        "developer": [(owner, "developer")],
        "admin": [(owner, "group_admin")],
        "admin_both": [(owner, "group_admin"), (sibling, "viewer"), (other_group, "viewer")],
    }[role]
    user = await make_user(db_session)
    for group, grade in memberships:
        await make_membership(db_session, user=user, team=group, role=grade)
    actor = await principal_loaded_from_db(db_session, user=user)
    root = CurrentUser(
        id=uuid.uuid4(), email="r@example.com", role="super_admin", is_superuser=True
    )
    name = f"svc-{uuid.uuid4().hex[:8]}"
    view = await catalog.create_service(
        db_session,
        root,
        owner_group_id=owner.id,
        name=name,
        owner_team=None,
        exposure="unknown",
        environment="unknown",
        data_classification="unknown",
    )
    service_id, project_id = view.service.id, project.id
    db_session.add(
        SecurityCheckRun(
            project_id=project_id,
            check_type="sast",
            source="sarif_upload",
            processing_status="queued",
            document_sha256="0" * 64,
            document_bytes=2,
            reported_service=name if state == "reported" else "another",
            reported_environment="production",
        )
    )
    await db_session.commit()

    expected = _expected_suggestion_error(role)
    if expected is None:
        rows, total = await suggestions.link_suggestions(
            db_session, actor, service_id, limit=50, offset=0
        )
        assert [r.project_id for r in rows] == ([project_id] if state == "reported" else [])
        assert total == len(rows)
        return
    with pytest.raises(catalog.ServiceCatalogError) as caught:
        await suggestions.link_suggestions(db_session, actor, service_id, limit=50, offset=0)
    assert type(caught.value).__name__ == expected, caught.value
    assert name not in str(caught.value)


# ---------------------------------------------------------------------------
# gate verdicts (unit 4-11) x the four 409s
#
# POST /v1/projects/{id}/gate-verdicts answers project_archived,
# verdict_busy, status_name_unavailable and evidence_changed with 409. Each
# comes after the project's 404 (outsider, another project's key) and the
# role's 403 (viewer). Archived and busy are produced by real state; the
# other two are produced by the service function that raises them.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "state",
    ["archived", "busy", "status-name-unavailable", "evidence-changed", "too-many-writes"],
)
async def test_gate_verdict_conflicts_stay_behind_the_permission_gate(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient
    from sqlalchemy import text, update

    from api.v1.gate_verdicts import router
    from models import Project
    from services import gate_verdict_posting, gate_verdict_service
    from services.gate_verdict_service import (
        HEAD_LOCK_CLASS,
        SLOT_LOCK_CLASS,
        EvidenceMissing,
        StatusNameUnavailable,
        status_name_for,
    )
    from tests._security_check_upload import build_app, issue_key, jwt_for

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    from core.config import GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "false")
    monkeypatch.setattr(gate_verdict_service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    sibling = await make_project(db_session, team=team)
    member = await make_user(db_session)
    await make_membership(db_session, user=member, team=team, role="developer")
    viewer = await make_user(db_session)
    await make_membership(db_session, user=viewer, team=team, role="viewer")
    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=elsewhere, role="group_admin")
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False, class_=AsyncSession)
    _, sibling_key = await issue_key(factory, issuer=member, project_id=sibling.id)
    sha = "c" * 40
    name = await status_name_for(db_session, project)
    await db_session.commit()

    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project.id).values(archived_at=datetime.now(UTC))
        )
        await db_session.commit()
    elif state == "status-name-unavailable":

        async def no_name(*_: Any, **__: Any) -> str:
            raise StatusNameUnavailable()

        monkeypatch.setattr(gate_verdict_posting, "status_name_for", no_name)
    elif state == "evidence-changed":

        async def gone(*_: Any, **__: Any) -> Any:
            raise EvidenceMissing(True, ())

        monkeypatch.setattr(gate_verdict_posting, "record_verdict", gone)

    app = build_app()
    app.include_router(router)
    bearers = {
        "outsider": (jwt_for(outsider), 404),
        "sibling-key": (sibling_key, 404),
        "viewer": (jwt_for(viewer), 403),
        "member": (jwt_for(member), 429 if state == "too-many-writes" else 409),
    }
    answers = {}
    async with factory() as holder:
        if state == "busy":
            await holder.execute(
                text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
                {"c": HEAD_LOCK_CLASS, "k": f"{project.id}:{sha}:{name}"},
            )
        if state == "too-many-writes":
            monkeypatch.setenv("GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT", "1")
            await holder.execute(
                text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
                {"c": SLOT_LOCK_CLASS, "k": f"{project.id}:0"},
            )
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            for who, (bearer, _) in bearers.items():
                answers[who] = await client.post(
                    f"/v1/projects/{project.id}/gate-verdicts",
                    json={"commit_sha": sha},
                    headers={"authorization": f"Bearer {bearer}"},
                )
        await holder.rollback()
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    for who, (_, expected) in bearers.items():
        assert answers[who].status_code == expected, (who, answers[who].text)
        if expected not in (409, 429):
            # The problem's instance echoes the path, and a project id can
            # contain "409" or "429" by chance.
            text_ = answers[who].text.replace(str(project.id), "")
            assert "409" not in text_ and "archived" not in text_ and "429" not in text_, who
    slug = {"busy": "verdict-busy", "archived": "project-archived"}.get(state, state)
    assert answers["member"].json()["type"].endswith("gate-verdict-" + slug)


# POST .../gate-verdicts/{verdict_id}/clear-refs: its own 409, a verdict that is not
# in force any more, and an archived project. A developer may ask for a verdict, but
# not clear its refs.


@pytest.mark.parametrize("state", ["superseded", "archived"])
async def test_clearing_the_refs_of_a_verdict_hides_its_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient
    from sqlalchemy import update

    from api.v1.gate_verdicts import router
    from core.config import GATE_VERDICT_REPOST_TASK
    from models import GateVerdict, Project
    from services.gate_verdict_service import status_name_for
    from tasks.celery_app import celery_app
    from tests._security_check_upload import build_app, issue_key, jwt_for

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "false")
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    people = {}
    for who, group, role in (
        ("outsider", elsewhere, "group_admin"),
        ("viewer", team, "viewer"),
        ("developer", team, "developer"),
        ("admin", team, "group_admin"),
    ):
        people[who] = await make_user(db_session)
        await make_membership(db_session, user=people[who], team=group, role=role)
    # An admin, but not here.
    people["admin elsewhere"] = await make_user(db_session)
    for group, role in ((elsewhere, "group_admin"), (team, "developer")):
        await make_membership(
            db_session, user=people["admin elsewhere"], team=group, role=role
        )
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False, class_=AsyncSession)
    _, key = await issue_key(factory, issuer=people["developer"], project_id=project.id)
    verdict = GateVerdict(
        project_id=project.id,
        commit_sha="c" * 40,
        status_name=await status_name_for(db_session, project),
        is_head=state != "superseded",
        checks=[],
        overall="fail",
        target_state="failure",
    )
    db_session.add(verdict)
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project.id).values(archived_at=datetime.now(UTC))
        )
    await db_session.commit()

    app = build_app()
    app.include_router(router)
    expected = {"outsider": 404, "viewer": 403, "developer": 403, "key": 401, "admin": 409}
    expected["admin elsewhere"] = 403
    bearers = {who: jwt_for(user) for who, user in people.items()} | {"key": key}
    path = f"/v1/projects/{project.id}/gate-verdicts/{verdict.id}/clear-refs"
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        answers = {
            who: await client.post(path, headers={"authorization": f"Bearer {bearer}"})
            for who, bearer in bearers.items()
        }
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()
    assert {who: answer.status_code for who, answer in answers.items()} == expected
    for who in expected.keys() - {"admin"}:
        said = answers[who].json()
        assert "superseded" not in str(said) and "archived" not in str(said), who
    slug = {"superseded": "verdict-superseded", "archived": "project-archived"}[state]
    assert answers["admin"].json()["type"].endswith("gate-verdict-" + slug)


@pytest.mark.parametrize("archived", [False, True])
@pytest.mark.parametrize("has_row", [True, False])
async def test_scan_schedule_state_stays_behind_the_permission_gate(
    db_session: AsyncSession, has_row: bool, archived: bool
) -> None:
    import sqlalchemy as sa

    from models import Project
    from schemas.scan_schedule import ScanScheduleUpsertIn
    from services import scan_schedule_service as schedules

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    other = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    project_id = project.id
    payload = ScanScheduleUpsertIn(is_active=True, cadence="daily", hour=9, timezone="UTC")
    actors, members = {}, {}
    for name, group, role in (
        ("stranger", other, "group_admin"),
        ("viewer", team, "viewer"),
        ("developer", team, "developer"),
        ("demoted", team, "group_admin"),
        ("admin", team, "group_admin"),
    ):
        user = await make_user(db_session)
        members[name] = await make_membership(db_session, user=user, team=group, role=role)
        actors[name] = await principal_loaded_from_db(db_session, user=user)
    # The principal still carries the role it was loaded with.
    members["demoted"].role = "developer"
    await db_session.commit()
    if has_row:
        await schedules.upsert_project_schedule(
            db_session, actors["admin"], project_id=project_id, payload=payload
        )
    if archived:
        await db_session.execute(
            sa.update(Project).where(Project.id == project_id).values(archived_at=sa.func.now())
        )
        await db_session.commit()

    async def write(name: str, target: uuid.UUID) -> object:
        return await schedules.upsert_project_schedule(
            db_session, actors[name], project_id=target, payload=payload
        )

    async def delete(name: str, target: uuid.UUID) -> object:
        return await schedules.delete_project_schedule(
            db_session, actors[name], project_id=target
        )

    async def read(name: str, target: uuid.UUID) -> object:
        return await schedules.get_project_schedule(db_session, actors[name], project_id=target)

    async def effective(name: str, target: uuid.UUID) -> object:
        return await schedules.get_effective_schedule(db_session, actors[name], project_id=target)

    unknown = uuid.uuid4()
    for call in (read, effective, write, delete):
        messages = set()
        for target in (project_id, unknown):
            with pytest.raises(schedules.ScanScheduleScopeNotFound) as hidden:
                await call("stranger", target)
            messages.add(str(hidden.value).replace(str(target), "<id>"))
        assert len(messages) == 1
    for call in (write, delete):
        for name in ("viewer", "developer", "demoted"):
            with pytest.raises(schedules.ScanScheduleForbidden):
                await call(name, project_id)
    assert (await read("viewer", project_id) is not None) is has_row
    if archived:
        for call in (write, delete):
            with pytest.raises(schedules.ScanScheduleProjectArchived):
                await call("admin", project_id)
        # The refused writes left the row as it was.
        assert (await read("viewer", project_id) is not None) is has_row
    else:
        assert await delete("admin", project_id) is has_row


@pytest.mark.parametrize("state", ["active", "archived", "busy"])
async def test_project_restore_state_stays_behind_the_permission_gate(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """A project another group owns answers 403, as every project route does;
    neither its archive state nor a held lock changes that answer."""
    from schemas.scan import ProjectUpdate
    from services import finding_exception_service
    from services.project_restore import update_project
    from services.project_service import ProjectBusy, ProjectForbidden, ProjectNotFound
    from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL, _judgment_lock_params

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setattr(
        finding_exception_service, "security_finding_api_lock_timeout_seconds", lambda: 1
    )
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    other = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team, archived=state != "active")
    project_id = project.id
    actors = {}
    for name, group, role in (
        ("stranger", other, "group_admin"),
        ("viewer", team, "viewer"),
        ("developer", team, "developer"),
        ("admin", team, "group_admin"),
    ):
        user = await make_user(db_session)
        await make_membership(db_session, user=user, team=group, role=role)
        actors[name] = await principal_loaded_from_db(db_session, user=user)
    payload = ProjectUpdate(archived=False)

    async with AsyncSession(db_session.bind) as holder:
        if state == "busy":
            await holder.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, "sast"))
        messages = set()
        for name in ("stranger", "viewer", "developer"):
            with pytest.raises(ProjectForbidden) as denied:
                await update_project(
                    db_session, project_id=project_id, payload=payload, actor=actors[name]
                )
            messages.add(str(denied.value))
        assert len(messages) == 1 and "archiv" not in messages.pop()
        with pytest.raises(ProjectNotFound):
            await update_project(
                db_session, project_id=uuid.uuid4(), payload=payload, actor=actors["admin"]
            )
        if state == "busy":
            with pytest.raises(ProjectBusy):
                await update_project(
                    db_session, project_id=project_id, payload=payload, actor=actors["admin"]
                )
        else:
            restored = await update_project(
                db_session, project_id=project_id, payload=payload, actor=actors["admin"]
            )
            assert restored.archived_at is None
        await holder.rollback()


@pytest.mark.parametrize("state", ["none", "recorded", "stale", "no-obligation", "archived"])
@pytest.mark.parametrize("operation", ["record", "clear"])
async def test_obligation_record_state_stays_behind_the_permission_gate(
    db_session: AsyncSession, operation: str, state: str
) -> None:
    """Visibility (404), then the grade (403), then the archive (409), then
    whether a record or the obligation exists. A viewer of the group who is a developer elsewhere is
    still a viewer here."""
    from models import License, Obligation
    from services import obligation_fulfilment_service as service

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    other = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team, archived=state == "archived")
    project_id = project.id
    suffix = uuid.uuid4().hex[:10]
    lic = License(spdx_id=f"SPDX-{suffix}", name=f"License {suffix}", category="allowed")
    db_session.add(lic)
    await db_session.flush()
    obligation = Obligation(license_id=lic.id, kind="attribution", text="keep the notice")
    db_session.add(obligation)
    await db_session.commit()
    obligation_id = uuid.uuid4() if state == "no-obligation" else obligation.id

    actors = {}
    for name, roles in (
        ("stranger", {other: "group_admin"}),
        ("viewer", {team: "viewer"}),
        ("viewer-developer-elsewhere", {team: "viewer", other: "developer"}),
        ("developer", {team: "developer"}),
    ):
        user = await make_user(db_session)
        for group, role in roles.items():
            await make_membership(db_session, user=user, team=group, role=role)
        actors[name] = await principal_loaded_from_db(db_session, user=user)

    async def act(who: str, version: int | None = None, target: uuid.UUID = project_id) -> Any:
        if operation == "clear":
            return await service.clear_fulfilment(
                db_session, actors[who], project_id=target, obligation_id=obligation_id
            )
        return await service.record_fulfilment(
            db_session,
            actors[who],
            project_id=target,
            obligation_id=obligation_id,
            status="done",
            assignee_user_id=None,
            due_on=None,
            evidence_note=None,
            evidence_url=None,
            if_match_version=version,
        )

    if state in ("recorded", "stale"):
        await service.record_fulfilment(
            db_session,
            actors["developer"],
            project_id=project_id,
            obligation_id=obligation_id,
            status="in_progress",
            assignee_user_id=None,
            due_on=None,
            evidence_note=None,
            evidence_url=None,
            if_match_version=None,
        )
    version = 99 if state == "stale" else None

    with pytest.raises(service.FulfilmentNotFound) as hidden:
        await act("stranger", version)
    assert str(hidden.value) == f"project {project_id} not found"
    nowhere = uuid.uuid4()
    with pytest.raises(service.FulfilmentNotFound) as absent:
        await act("stranger", version, nowhere)
    assert str(absent.value) == f"project {nowhere} not found"

    refusals = set()
    for who in ("viewer", "viewer-developer-elsewhere"):
        with pytest.raises(service.FulfilmentForbidden) as denied:
            await act(who, version)
        refusals.add(str(denied.value))
    assert refusals == {"this requires role >= developer in the project's group"}

    if state == "archived":
        with pytest.raises(service.FulfilmentProjectArchived) as archived:
            await act("developer", version)
        assert archived.value.status_code == 409
        assert await service.list_fulfilments(
            db_session, actors["viewer"], project_id=project_id
        ) == []
    elif operation == "clear":
        assert await act("developer") is (state in ("recorded", "stale"))
    elif state == "no-obligation":
        with pytest.raises(service.FulfilmentNotFound):
            await act("developer")
    elif state == "stale":
        with pytest.raises(service.FulfilmentEtagMismatch):
            await act("developer", version)
    else:
        assert (await act("developer")).status == "done"


@pytest.mark.parametrize("stored", [True, False])
@pytest.mark.parametrize("masked", [True, False])
async def test_an_address_change_hides_the_stored_credential(
    db_session: AsyncSession, stored: bool, masked: bool
) -> None:
    """Whether a project has a git credential, and which server it is for, is
    answered to a group admin of its group only."""
    from core.crypto import encrypt_secret
    from schemas.scan import ProjectUpdate
    from services.project_service import (
        ProjectForbidden,
        ProjectGitCredentialRequired,
        ProjectGitUrlMasked,
        update_project,
    )

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    other = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team, git_url="https://8.8.8.8/o/r")
    project_id = project.id
    if stored:
        project.git_credential_encrypted = encrypt_secret("matrix-value")
        await db_session.commit()
    payload = ProjectUpdate(git_url=f"https://{'***@' if masked else ''}1.1.1.1/o/r")

    messages = set()
    for group, role in ((other, "group_admin"), (team, "viewer"), (team, "developer")):
        user = await make_user(db_session)
        await make_membership(db_session, user=user, team=group, role=role)
        actor = await principal_loaded_from_db(db_session, user=user)
        with pytest.raises(ProjectForbidden) as denied:
            await update_project(db_session, project_id=project_id, payload=payload, actor=actor)
        messages.add(str(denied.value))
    assert len(messages) == 1

    user = await make_user(db_session)
    await make_membership(db_session, user=user, team=team, role="group_admin")
    actor = await principal_loaded_from_db(db_session, user=user)
    if masked or stored:
        expected = ProjectGitUrlMasked if masked else ProjectGitCredentialRequired
        with pytest.raises(expected):
            await update_project(db_session, project_id=project_id, payload=payload, actor=actor)
    else:
        changed = await update_project(
            db_session, project_id=project_id, payload=payload, actor=actor
        )
        assert changed.git_url == "https://1.1.1.1/o/r"


@pytest.mark.parametrize("position", ["base", "target"])
async def test_release_diff_answers_an_outsider_before_reading_the_scans(
    db_session: AsyncSession, position: str
) -> None:
    """The answer to a caller outside the project's group is the same whatever
    the scan ids name. The control: a member's answer does differ."""
    from httpx import ASGITransport, AsyncClient

    from core.security import create_access_token
    from main import app

    org = await make_organization(db_session)
    owning, other = (
        await make_team(db_session, organization=org),
        await make_team(db_session, organization=org),
    )
    project = await make_project(db_session, team=owning)
    elsewhere = await make_project(db_session, team=other)
    good = await make_scan(db_session, project=project, status="succeeded")
    scans = {
        "succeeded": good.id,
        "failed": (await make_scan(db_session, project=project, status="failed")).id,
        "other project": (
            await make_scan(db_session, project=elsewhere, status="succeeded")
        ).id,
        "missing": uuid.uuid4(),
    }
    headers = {}
    for who, team in (("outsider", other), ("member", owning)):
        user = await make_user(db_session)
        await make_membership(db_session, user=user, team=team, role="viewer")
        token = create_access_token(subject=str(user.id))
        headers[who] = {"Authorization": f"Bearer {token}"}

    async def ask(who: str, scan_id: uuid.UUID) -> tuple[int, dict[str, Any]]:
        params = {"base": str(good.id), "target": str(good.id), position: str(scan_id)}
        response = await client.get(
            f"/v1/projects/{project.id}/diff", params=params, headers=headers[who]
        )
        return response.status_code, response.json()

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        outsider = {state: await ask("outsider", scan) for state, scan in scans.items()}
        member = {state: (await ask("member", scan))[0] for state, scan in scans.items()}

    assert member == {"succeeded": 200, "failed": 404, "other project": 404, "missing": 404}
    assert outsider["succeeded"][0] == 403
    assert all(answer == outsider["succeeded"] for answer in outsider.values()), outsider
