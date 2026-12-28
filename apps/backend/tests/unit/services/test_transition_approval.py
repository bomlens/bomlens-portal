"""
Two people, or it is not a review.

The rule these tests exist for is that the person who asked cannot be the
person who agrees. Everything else here is arrangement; that one line is the
difference between a control and a formality, and it is checked on the user id
rather than the grade because two administrators reviewing each other is the
arrangement this supports and one administrator reviewing themselves is not.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import CurrentUser
from models import User
from services.finding_approval_service import list_pending
from services.gate_policy_service import statuses_requiring_approval
from services.sca_verdict_seed import link_seeded_scan
from services.transition_approval_service import (
    ApprovalAlreadyOpen,
    open_request,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_for,
    unique_suffix,
)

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


def _principal(user: User, team_id: uuid.UUID) -> CurrentUser:
    return principal_for(user, team_ids=[team_id], role="group_admin")


async def _seed_finding(session: AsyncSession):
    from models import (
        Component,
        ComponentVersion,
        ScanComponent,
        Vulnerability,
        VulnerabilityFinding,
    )

    org = await make_organization(session)
    team = await make_team(session, organization=org)
    project = await make_project(session, team=team)
    scan = await make_scan(session, project=project, status="succeeded")

    suffix = unique_suffix()
    purl = f"pkg:npm/appr-{suffix}"
    component = Component(purl=purl, package_type="npm", name=f"appr-{suffix}")
    session.add(component)
    await session.commit()
    await session.refresh(component)

    version = ComponentVersion(
        component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0"
    )
    session.add(version)
    await session.commit()
    await session.refresh(version)

    session.add(
        ScanComponent(scan_id=scan.id, component_version_id=version.id, direct=True, raw_data={})
    )
    vulnerability = Vulnerability(
        external_id=f"CVE-2024-{suffix}", source="NVD", severity="high", summary="fixture"
    )
    session.add(vulnerability)
    await session.commit()
    await session.refresh(vulnerability)

    finding = VulnerabilityFinding(
        scan_id=scan.id,
        component_version_id=version.id,
        vulnerability_id=vulnerability.id,
    )
    session.add(finding)
    await session.commit()
    # A request names the identity row the scan row links to (stage 2b-17).
    scan_id = scan.id
    linked = await session.run_sync(lambda sync: link_seeded_scan(sync, scan_id))
    await session.commit()
    return org, team, project, linked[finding.id]


# ---------------------------------------------------------------------------
# Which transitions need a second person
# ---------------------------------------------------------------------------


async def test_no_policy_means_no_transition_needs_a_second_person(
    db_session: AsyncSession,
) -> None:
    """The default, and the reason this can ship before anyone configures it."""
    _, _, project, _ = await _seed_finding(db_session)

    assert await statuses_requiring_approval(db_session, project.id) == frozenset()


async def test_the_policy_names_which_statuses_need_one(db_session: AsyncSession) -> None:
    from models import GatePolicy

    org, _, project, _ = await _seed_finding(db_session)
    db_session.add(
        GatePolicy(
            organization_id=org.id,
            team_id=None,
            approval_required_statuses=["suppressed", "not_affected"],
        )
    )
    await db_session.commit()

    assert await statuses_requiring_approval(db_session, project.id) == frozenset(
        {"suppressed", "not_affected"}
    )


async def test_a_team_cannot_switch_off_what_its_organization_required(
    db_session: AsyncSession,
) -> None:
    """The finding that made this a union rather than a fall-through.

    Every other field on the policy falls through, so a team row wins wherever
    it has a value. An empty list is a value, so a team administrator could
    write one, watch the organization's requirement vanish, make the change
    alone, and put the list back. The only grade that can reach a gated status
    is the same grade that can write that row, so the control belonged to
    exactly the person it was aimed at.
    """
    from models import GatePolicy

    org, team, project, _ = await _seed_finding(db_session)
    db_session.add(
        GatePolicy(
            organization_id=org.id,
            team_id=None,
            approval_required_statuses=["suppressed"],
        )
    )
    db_session.add(
        GatePolicy(
            organization_id=org.id,
            team_id=team.id,
            approval_required_statuses=[],
        )
    )
    await db_session.commit()

    assert await statuses_requiring_approval(db_session, project.id) == frozenset(
        {"suppressed"}
    )


async def test_a_team_may_ask_for_more_than_its_organization(
    db_session: AsyncSession,
) -> None:
    """Stricter is the direction that is safe to delegate."""
    from models import GatePolicy

    org, team, project, _ = await _seed_finding(db_session)
    db_session.add(
        GatePolicy(
            organization_id=org.id,
            team_id=None,
            approval_required_statuses=["suppressed"],
        )
    )
    db_session.add(
        GatePolicy(
            organization_id=org.id,
            team_id=team.id,
            approval_required_statuses=["not_affected"],
        )
    )
    await db_session.commit()

    assert await statuses_requiring_approval(db_session, project.id) == frozenset(
        {"suppressed", "not_affected"}
    )


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------








# ---------------------------------------------------------------------------
# Sequences
# ---------------------------------------------------------------------------


async def test_only_one_request_may_be_open_for_a_finding(
    db_session: AsyncSession,
) -> None:
    """Otherwise an approver decides one of two questions and cannot tell which."""
    _, team, _, finding = await _seed_finding(db_session)
    first = await make_user(db_session)
    second = await make_user(db_session)
    await open_request(
        db_session,
        _principal(first, team.id),
        security_finding_id=finding,
        caller_subject="finding",
        team_id=team.id,
        target_status="suppressed",
        justification="one",
    )

    with pytest.raises(ApprovalAlreadyOpen):
        await open_request(
            db_session,
            _principal(second, team.id),
            security_finding_id=finding,
        caller_subject="finding",
            team_id=team.id,
            target_status="not_affected",
            justification="two",
        )


async def test_a_rolled_back_conflict_does_not_leak_an_audit_row_into_the_next_write(
    db_session: AsyncSession,
) -> None:
    """#170: the rejected second request must not haunt a later write.

    ``core.audit``'s ``before_flush`` listener stages a CREATE audit row for
    the second request's ``TransitionApproval`` before the flush that rejects
    it. Before the general ``after_soft_rollback`` fix, that staged entry
    survived ``open_request``'s ``session.rollback()`` (``session.info`` lives
    on the session, not the transaction) and rode along into whatever this
    session flushed next: a legitimate, unrelated request would get an extra
    audit row describing a request that was never created.
    """
    from sqlalchemy import func, select

    from models import AuditLog

    # This table accumulates real committed rows across every test in the
    # module (commit-eager pattern, no per-test rollback), so scope the audit
    # query to what THIS test wrote, not the whole table's history. The
    # boundary must come from Postgres's own clock (`created_at`'s source),
    # not Python's: the app clock can trail the DB's by seconds, which would
    # wrongly exclude rows this test just wrote.
    test_started_at = (await db_session.execute(select(func.now()))).scalar_one()

    _, team, _, finding_one = await _seed_finding(db_session)
    _, team_two, _, finding_two = await _seed_finding(db_session)
    first = await make_user(db_session)
    second = await make_user(db_session)
    third = await make_user(db_session)
    # Capture plain values before the conflict below: `session.rollback()`
    # expires every object already loaded in the session (SQLAlchemy always
    # does this on rollback, regardless of `expire_on_commit`), and touching
    # an expired attribute on an AsyncSession-bound object outside an
    # `await` raises MissingGreenlet rather than transparently refreshing it.
    team_id, team_two_id = team.id, team_two.id
    finding_one_id, finding_two_id = finding_one, finding_two
    first_principal = _principal(first, team_id)
    second_principal = _principal(second, team_id)
    third_principal = _principal(third, team_two_id)

    opened = await open_request(
        db_session,
        first_principal,
        security_finding_id=finding_one_id,
        caller_subject="finding",
        team_id=team_id,
        target_status="suppressed",
        justification="one",
    )
    opened_id = opened.id
    with pytest.raises(ApprovalAlreadyOpen):
        await open_request(
            db_session,
            second_principal,
            security_finding_id=finding_one_id,
        caller_subject="finding",
            team_id=team_id,
            target_status="not_affected",
            justification="two",
        )

    legitimate = await open_request(
        db_session,
        third_principal,
        security_finding_id=finding_two_id,
        caller_subject="finding",
        team_id=team_two_id,
        target_status="suppressed",
        justification="unrelated",
    )
    legitimate_id = legitimate.id

    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "transition_approvals",
                    AuditLog.action == "create",
                    AuditLog.created_at >= test_started_at,
                )
            )
        )
        .scalars()
        .all()
    )
    # Exactly the two requests that actually succeeded, not a third row for
    # the rejected one, and not a row with the wrong (None or stale) target_id.
    assert {r.target_id for r in rows} == {str(opened_id), str(legitimate_id)}










async def test_the_queue_is_scoped_to_the_teams_asked_for(db_session: AsyncSession) -> None:
    _, team_a, _, finding_a = await _seed_finding(db_session)
    _, team_b, _, finding_b = await _seed_finding(db_session)
    requester = await make_user(db_session)
    await open_request(
        db_session,
        _principal(requester, team_a.id),
        security_finding_id=finding_a,
        caller_subject="finding",
        team_id=team_a.id,
        target_status="suppressed",
        justification="a",
    )
    await open_request(
        db_session,
        _principal(requester, team_b.id),
        security_finding_id=finding_b,
        caller_subject="finding",
        team_id=team_b.id,
        target_status="suppressed",
        justification="b",
    )

    reader = await make_user(db_session)
    queue, total = await list_pending(
        db_session, principal_for(reader, team_ids=[team_a.id]), limit=50
    )

    assert [view.row.security_finding_id for view in queue] == [finding_a]
    assert total == 1


