# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every count on the dashboard and the project list is of the gate's scan.

Each scan of a project carries its own number of critical, known-exploited
findings that are past their due date, so a count names the scan it was read
from. The layouts put the default branch's scan before, after and without scans
of other branches.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import CurrentUser
from models import (
    Component,
    ComponentVersion,
    License,
    LicenseFinding,
    Project,
    Scan,
    ScanComponent,
    Vulnerability,
    VulnerabilityFinding,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_for,
    unique_suffix,
)

pytestmark = pytest.mark.integration

NOW = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest_asyncio.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(os.environ["DATABASE_URL"], future=True)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        yield session
    await engine.dispose()


async def _packages(session: AsyncSession, scan_id: uuid.UUID, count: int) -> None:
    """``count`` packages, each with an overdue critical and a forbidden license."""
    tag = unique_suffix()
    license_ = License(spdx_id=f"LicenseRef-{tag}", name=tag, category="forbidden")
    session.add(license_)
    for n in range(count):
        component = Component(purl=f"pkg:npm/p-{tag}-{n}", package_type="npm", name=f"p-{tag}-{n}")
        vulnerability = Vulnerability(
            external_id=f"CVE-{tag}-{n}",
            source="NVD",
            severity="critical",
            kev=True,
            kev_due_date=date(2024, 1, 1),
        )
        session.add_all([component, vulnerability])
        await session.flush()
        version = ComponentVersion(
            component_id=component.id, version="1.0.0", purl_with_version=f"{component.purl}@1.0.0"
        )
        session.add(version)
        await session.flush()
        session.add_all(
            [
                ScanComponent(
                    scan_id=scan_id, component_version_id=version.id, direct=True, raw_data={}
                ),
                VulnerabilityFinding(
                    scan_id=scan_id,
                    component_version_id=version.id,
                    vulnerability_id=vulnerability.id,
                ),
                LicenseFinding(
                    scan_id=scan_id,
                    component_version_id=version.id,
                    license_id=license_.id,
                    kind="concluded",
                    source_path="package.json",
                ),
            ]
        )
    await session.commit()


#: ``(ref, days ago, findings)`` of each scan.
Layout = list[tuple[str | None, int, int]]


async def _project(
    session: AsyncSession, scans: Layout, *, default_branch: str | None = None
) -> tuple[CurrentUser, Project]:
    team = await make_team(session, organization=await make_organization(session))
    user = await make_user(session)
    await make_membership(session, user=user, team=team)
    project = await make_project(session, team=team)
    project.default_branch = default_branch
    await session.commit()
    for ref, days_ago, findings in scans:
        scan = await make_scan(
            session,
            project=project,
            status="succeeded",
            ref=ref,
            created_at=NOW - timedelta(days=days_ago),
        )
        await _packages(session, scan.id, findings)
    return principal_for(user, team_ids=[team.id]), project


@pytest.mark.parametrize(
    ("scans", "default_branch", "expected"),
    [
        pytest.param([("main", 3, 2), ("feature/x", 1, 0)], None, 2, id="newer-branch-is-clean"),
        pytest.param([("main", 3, 0), ("feature/x", 1, 3)], None, 0, id="newer-branch-has-more"),
        pytest.param([("main", 3, 1), (None, 1, 4)], None, 1, id="newer-scan-without-a-ref"),
        pytest.param([("feature/x", 3, 1), ("feature/y", 1, 2)], None, 2, id="no-default-scan"),
        pytest.param([("main", 1, 1), ("trunk", 3, 2)], "trunk", 2, id="named-default-branch"),
        pytest.param([("main", 3, 1), ("main", 1, 2)], None, 2, id="one-branch"),
        pytest.param([("main", 3, 2), ("dev", 1, 1)], "", 2, id="empty-default-branch"),
        pytest.param([("trunk", 3, 2), ("main", 1, 1)], " trunk ", 2, id="padded-default-branch"),
    ],
)
async def test_every_count_reads_the_scan_the_gate_reads(
    db_session: AsyncSession, scans: Layout, default_branch: str | None, expected: int
) -> None:
    from services.action_queue_service import filter_queue_projects, get_action_queue
    from services.dashboard_portfolio_service import get_dashboard_portfolio
    from services.dashboard_service import get_dashboard_summary
    from services.dashboard_trends_service import get_dashboard_trends
    from services.policy_gate import evaluate_gate
    from services.project_list_enrichment import enrich_project_rows

    actor, project = await _project(db_session, scans, default_branch=default_branch)
    in_some_project = 1 if expected else 0
    # The queue ends the transaction, which expires the loaded row.
    project_id = project.id

    assert (await evaluate_gate(db_session, project.id)).critical_cve_count == expected

    summary = await get_dashboard_summary(db_session, actor=actor)
    assert summary.vulnerability_severity_counts.critical == expected
    assert summary.license_category_counts.prohibited == expected
    assert summary.project_severity_counts.critical == in_some_project
    assert summary.project_severity_counts.none == 1 - in_some_project
    assert summary.project_license_counts.forbidden == in_some_project

    _, severity, _, licenses, *_ = await enrich_project_rows(db_session, projects=[project])
    assert severity[project.id]["critical"] == expected
    assert licenses.get(project.id, {}).get("forbidden", 0) == expected

    grid = await get_dashboard_portfolio(db_session, actor=actor)
    [cell] = grid.teams[0].projects
    assert cell.critical == expected

    queue = await get_action_queue(db_session, actor=actor, now=NOW)
    assert queue.gate_blocked_count == in_some_project
    assert queue.kev_sla.project_count == in_some_project
    assert queue.kev_sla.overdue == in_some_project
    due = await filter_queue_projects(db_session, project_ids=[project_id], kev_due=True, now=NOW)
    assert due == [project_id] * in_some_project

    # Every scan inside the window, then every one before it.
    for now in (NOW, NOW + timedelta(days=30)):
        trends = await get_dashboard_trends(db_session, actor=actor, days=7, now=now)
        assert trends.points[-1].critical_open == expected
        assert trends.points[-1].kev_open == expected


async def test_past_levels_follow_the_scan_that_was_current_on_each_day(
    db_session: AsyncSession,
) -> None:
    """Another branch counts until the default branch has a scan, and not after."""
    from services.dashboard_trends_service import get_dashboard_trends

    actor, _ = await _project(
        db_session,
        [("feature/x", 5, 4), ("main", 4, 1), ("feature/x", 3, 5), (None, 2, 6), ("main", 1, 2)],
    )

    trends = await get_dashboard_trends(db_session, actor=actor, days=7, now=NOW)

    assert [p.critical_open for p in trends.points] == [0, 4, 1, 1, 1, 2, 2]
    assert [p.kev_open for p in trends.points] == [0, 4, 1, 1, 1, 2, 2]
    # A scan of any branch is still a scan of that day.
    assert [p.scan_count for p in trends.points] == [0, 1, 1, 1, 1, 1, 0]


async def test_a_window_that_opens_on_the_default_branch_keeps_to_it(
    db_session: AsyncSession,
) -> None:
    from services.dashboard_trends_service import get_dashboard_trends

    actor, _ = await _project(db_session, [("main", 12, 2), ("feature/x", 10, 7), ("dev", 2, 9)])

    trends = await get_dashboard_trends(db_session, actor=actor, days=7, now=NOW)

    assert {p.critical_open for p in trends.points} == {2}


async def test_scans_created_at_the_same_time_are_told_apart_alike(
    db_session: AsyncSession,
) -> None:
    """Rows of one transaction share ``created_at``; the later completed one
    is current, for the gate and for each count."""
    from services.dashboard_service import get_dashboard_summary
    from services.dashboard_trends_service import get_dashboard_trends
    from services.policy_gate import evaluate_gate

    # The lower id completes last in one project and first in the other, so
    # neither order of ids gives both answers.
    for lower_is_last in (True, False):
        actor, project = await _project(db_session, [])
        low, high = sorted([uuid.uuid4(), uuid.uuid4()])
        for scan_id, findings in ((low, 1), (high, 2)):
            last = (scan_id == low) == lower_is_last
            scan = Scan(
                id=scan_id,
                project_id=project.id,
                kind="source",
                status="succeeded",
                progress_percent=100,
                ref="main",
                scan_metadata={"ref": "main"},
                created_at=NOW - timedelta(days=1),
                completed_at=NOW - timedelta(hours=1 if last else 2),
            )
            db_session.add(scan)
            await db_session.commit()
            await _packages(db_session, scan_id, findings)
        expected = 1 if lower_is_last else 2

        assert (await evaluate_gate(db_session, project.id)).critical_cve_count == expected
        summary = await get_dashboard_summary(db_session, actor=actor)
        assert summary.vulnerability_severity_counts.critical == expected
        for now in (NOW, NOW + timedelta(days=30)):
            trends = await get_dashboard_trends(db_session, actor=actor, days=7, now=now)
            assert trends.points[-1].critical_open == expected


async def test_a_day_with_several_scans_ends_on_its_current_one(
    db_session: AsyncSession,
) -> None:
    from services.dashboard_trends_service import get_dashboard_trends

    # Listed oldest first; all on one day, five minutes apart.
    actor, project = await _project(db_session, [])
    for minutes, (ref, findings) in enumerate(
        [("dev", 7), ("main", 3), ("main", 1), ("dev", 5), (None, 6)]
    ):
        scan = await make_scan(
            db_session,
            project=project,
            status="succeeded",
            ref=ref,
            created_at=NOW - timedelta(days=1) + timedelta(minutes=5 * minutes),
        )
        await _packages(db_session, scan.id, findings)

    trends = await get_dashboard_trends(db_session, actor=actor, days=7, now=NOW)

    assert [p.critical_open for p in trends.points] == [0, 0, 0, 0, 0, 1, 1]
    assert trends.points[-2].scan_count == 5
