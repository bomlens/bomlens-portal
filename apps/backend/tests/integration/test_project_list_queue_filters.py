"""``GET /v1/projects?gate=blocked|kev_due=1|stale=1`` against the action queue.

The dashboard's action queue shows a number for each bucket and links it to
the project list with the matching filter. The two are separate layers (a
grouped aggregate on one side, a paged list on the other), and every way they
used to disagree is a fixture shape here:

* the queue's blocked list stops at ``BUCKET_LIMIT`` (10), so its length was
  never the count once more than ten projects were blocked: 13 here;
* the project list's own filters ran in the browser over one page of at most
  100, so anything past the first page vanished from a filtered list: 108
  stale projects here, read over two pages;
* the KEV number counted findings while its link opened projects: projects
  with several due findings here;
* the gate verdict depends on the owning team's licence policy: one project
  here is blocked only by a policy override, and the list must agree with
  ``evaluate_gate`` itself, not only with the queue.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import create_access_token
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    unique_suffix,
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


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    from main import app

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


def _bearer(user_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user_id))}"}


async def _component_version(session: AsyncSession) -> uuid.UUID:
    from models import Component, ComponentVersion

    suffix = unique_suffix()
    purl = f"pkg:npm/queue-filter-{suffix}"
    component = Component(purl=purl, package_type="npm", name=f"queue-filter-{suffix}")
    session.add(component)
    await session.flush()
    cv = ComponentVersion(
        component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0"
    )
    session.add(cv)
    await session.flush()
    return cv.id


async def _vulnerability(
    session: AsyncSession, *, severity: str, kev_due: date | None = None
) -> uuid.UUID:
    from models import Vulnerability

    vuln = Vulnerability(
        external_id=f"CVE-2024-{unique_suffix()}",
        source="NVD",
        severity=severity,
        summary="queue filter fixture",
        kev=kev_due is not None,
        kev_due_date=kev_due,
    )
    session.add(vuln)
    await session.flush()
    return vuln.id


async def _finding(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
    vulnerability_id: uuid.UUID,
    status: str = "new",
) -> None:
    from models import ScanComponent, VulnerabilityFinding

    cv_id = await _component_version(session)
    session.add(
        ScanComponent(scan_id=scan_id, component_version_id=cv_id, direct=True, raw_data={})
    )
    _finding = VulnerabilityFinding(
        scan_id=scan_id,
        component_version_id=cv_id,
        vulnerability_id=vulnerability_id,
    )
    session.add(_finding)
    await session.flush()
    await give_verdict(session, _finding, status=status)


@dataclass
class Portfolio:
    member_id: uuid.UUID
    team_id: uuid.UUID
    other_team_id: uuid.UUID
    blocked: set[uuid.UUID] = field(default_factory=set)
    kev_due: set[uuid.UUID] = field(default_factory=set)
    kev_overdue: set[uuid.UUID] = field(default_factory=set)
    stale: set[uuid.UUID] = field(default_factory=set)
    scanned: set[uuid.UUID] = field(default_factory=set)
    both_name: str = ""
    archived_blocked: uuid.UUID | None = None


async def _bulk_projects(
    session: AsyncSession, *, team_id: uuid.UUID, count: int, created_at: datetime
) -> list[uuid.UUID]:
    from models import Project

    projects = []
    for _ in range(count):
        suffix = unique_suffix()
        projects.append(
            Project(
                team_id=team_id,
                name=f"Queue filter {suffix}",
                slug=f"queue-filter-{suffix}",
                visibility="team",
                git_url="https://github.com/example/queue-filter.git",
                created_at=created_at,
            )
        )
    session.add_all(projects)
    await session.commit()
    return [p.id for p in projects]


async def _succeeded_scan(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    status: str = "succeeded",
    at: datetime | None = None,
) -> uuid.UUID:
    from models import Project

    project = await session.get(Project, project_id)
    assert project is not None
    scan = await make_scan(session, project=project, status=status, created_at=at)
    return scan.id


async def _seed(session: AsyncSession) -> Portfolio:
    """125 projects in one team, plus a second team the member cannot read."""
    from sqlalchemy import update

    from models import License, LicenseFinding, LicensePolicy, Project

    now = datetime.now(tz=UTC)
    today = now.date()
    old = now - timedelta(days=30)

    org = await make_organization(session)
    team = await make_team(session, organization=org)
    other = await make_team(session, organization=org)
    member = await make_user(session)
    await make_membership(session, user=member, team=team, role="developer")
    world = Portfolio(member_id=member.id, team_id=team.id, other_team_id=other.id)

    ids = await _bulk_projects(session, team_id=team.id, count=125, created_at=old)
    cursor = iter(ids)
    critical = await _vulnerability(session, severity="critical")

    # 12 blocked by an open critical finding. The first is also KEV overdue.
    for _ in range(12):
        pid = next(cursor)
        scan_id = await _succeeded_scan(session, pid)
        await _finding(session, scan_id=scan_id, vulnerability_id=critical)
        world.blocked.add(pid)
        world.scanned.add(pid)
    first_blocked = sorted(world.blocked)[0]

    # 1 blocked only because the team policy overrides an allowed licence.
    pid = next(cursor)
    scan_id = await _succeeded_scan(session, pid)
    spdx = f"MIT-{unique_suffix()}"
    lic = License(spdx_id=spdx, name=spdx, category="allowed")
    session.add(lic)
    await session.flush()
    cv_id = await _component_version(session)
    session.add(
        LicenseFinding(
            scan_id=scan_id,
            component_version_id=cv_id,
            license_id=lic.id,
            kind="concluded",
            source_path=f"path-{unique_suffix()}",
        )
    )
    session.add(
        LicensePolicy(
            organization_id=org.id,
            team_id=team.id,
            name="queue filter policy",
            enabled=True,
            category_overrides={spdx: "forbidden"},
            license_exceptions=[],
            unknown_license_category="conditional",
        )
    )
    await session.commit()
    world.blocked.add(pid)
    world.scanned.add(pid)

    # KEV: overdue (two findings, still one project), due soon, closed, too far.
    kev_overdue = await _vulnerability(session, severity="high", kev_due=today - timedelta(days=3))
    kev_soon = await _vulnerability(session, severity="high", kev_due=today + timedelta(days=3))
    kev_far = await _vulnerability(session, severity="high", kev_due=today + timedelta(days=20))
    blocked_scan = await _latest_scan(session, first_blocked)
    await _finding(session, scan_id=blocked_scan, vulnerability_id=kev_overdue)
    world.kev_due.add(first_blocked)
    world.kev_overdue.add(first_blocked)

    k1, k2, k3, k4 = (next(cursor) for _ in range(4))
    for pid, vuln, status in (
        (k1, kev_overdue, "new"),
        (k1, kev_soon, "new"),
        (k2, kev_soon, "new"),
        (k3, kev_soon, "fixed"),
        (k4, kev_far, "new"),
    ):
        scan_id = await _latest_scan(session, pid) or await _succeeded_scan(session, pid)
        await _finding(session, scan_id=scan_id, vulnerability_id=vuln, status=status)
        world.scanned.add(pid)
    await session.commit()
    world.kev_due |= {k1, k2}
    world.kev_overdue.add(k1)

    # Stale through an old success, and through a recent failure only.
    o1 = next(cursor)
    await _succeeded_scan(session, o1, at=now - timedelta(days=20))
    f1 = next(cursor)
    await _succeeded_scan(session, f1, status="failed")
    world.stale |= {o1, f1}
    world.scanned.add(o1)

    # Everything left has never been scanned and was created 30 days ago.
    world.stale |= set(cursor)
    assert len(world.stale) == 108

    # Shared name so `q` can single out the project that is in two buckets.
    world.both_name = f"Both buckets {unique_suffix()}"
    await session.execute(
        update(Project).where(Project.id == first_blocked).values(name=world.both_name)
    )

    # An archived blocked project: out of the queue and the default list.
    archived = await make_project(session, team=team, archived=True)
    scan_id = await _succeeded_scan(session, archived.id)
    await _finding(session, scan_id=scan_id, vulnerability_id=critical)
    world.archived_blocked = archived.id

    # The other team: blocked, KEV overdue and stale, none of it visible.
    outsider = await make_project(session, team=other)
    scan_id = await _succeeded_scan(session, outsider.id)
    await _finding(session, scan_id=scan_id, vulnerability_id=critical)
    await _finding(session, scan_id=scan_id, vulnerability_id=kev_overdue)
    await _bulk_projects(session, team_id=other.id, count=2, created_at=old)
    await session.commit()
    return world


async def _latest_scan(session: AsyncSession, project_id: uuid.UUID) -> uuid.UUID | None:
    from services.dashboard_service import _latest_succeeded_scan_ids

    found = await _latest_succeeded_scan_ids(session, project_ids=[project_id])
    return found[0] if found else None


async def _all_ids(
    client: httpx.AsyncClient, headers: dict[str, str], query: str
) -> tuple[list[uuid.UUID], int]:
    """Every row of a filtered list, paging at the server's ceiling of 100."""
    rows: list[uuid.UUID] = []
    total = -1
    for page in range(1, 10):
        response = await client.get(f"/v1/projects?{query}&size=100&page={page}", headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        total = body["total"]
        rows.extend(uuid.UUID(item["id"]) for item in body["items"])
        if len(rows) >= total or not body["items"]:
            break
    return rows, total


async def test_dashboard_counts_and_the_lists_they_open_are_the_same_sets(
    client: httpx.AsyncClient, db_session: AsyncSession
) -> None:
    from services.policy_gate import evaluate_gate

    world = await _seed(db_session)
    headers = _bearer(world.member_id)

    queue = (await client.get("/v1/dashboard/action-queue", headers=headers)).json()

    # The previews stop at ten; the counts do not.
    assert queue["gate_blocked_count"] == len(world.blocked) == 13
    assert len(queue["gate_blocked"]) == 10
    # The causes are of all thirteen, not of the ten shown.
    causes = {cause: n for cause, n in queue["gate_blocked_by"].items() if n}
    assert causes == {"critical": 12, "forbidden_license": 1}
    assert queue["stale_project_count"] == len(world.stale) == 108
    assert len(queue["stale_projects"]) == 10
    # KEV counts projects: k1 has two due findings and is one project.
    assert (
        queue["kev_sla"]
        == {
            "project_count": len(world.kev_due),
            "overdue": len(world.kev_overdue),
            "due_soon": len(world.kev_due - world.kev_overdue),
        }
        == {"project_count": 3, "overdue": 2, "due_soon": 1}
    )

    blocked, total = await _all_ids(client, headers, "gate=blocked")
    assert total == queue["gate_blocked_count"]
    assert set(blocked) == world.blocked
    assert {uuid.UUID(b["project_id"]) for b in queue["gate_blocked"]} <= set(blocked)

    stale, total = await _all_ids(client, headers, "stale=1")
    assert total == queue["stale_project_count"]
    assert len(stale) == len(set(stale)) == 108, "two pages, no row twice"
    assert set(stale) == world.stale

    kev, total = await _all_ids(client, headers, "kev_due=true")
    assert total == queue["kev_sla"]["project_count"]
    assert set(kev) == world.kev_due

    # The verdict is the gate's own, not just the queue's: every scanned
    # project, including the one blocked only by the policy override.
    for project_id in world.scanned:
        verdict = await evaluate_gate(db_session, project_id)
        assert (verdict.gate == "fail") == (project_id in world.blocked), project_id


async def test_filters_compose_with_each_other_and_with_the_column_filters(
    client: httpx.AsyncClient, db_session: AsyncSession
) -> None:
    world = await _seed(db_session)
    headers = _bearer(world.member_id)

    both, total = await _all_ids(client, headers, "gate=blocked&kev_due=1")
    assert total == 1
    assert both == sorted(world.blocked & world.kev_due)

    named, total = await _all_ids(client, headers, f"gate=blocked&q={world.both_name}")
    assert total == 1 and both == named

    nothing, total = await _all_ids(client, headers, "gate=blocked&stale=1")
    assert (nothing, total) == ([], 0)

    # Paging runs after the filter: page 3 of size 5 holds rows 11 to 13 of the 13.
    page = await client.get("/v1/projects?gate=blocked&size=5&page=3", headers=headers)
    body = page.json()
    assert body["total"] == 13
    assert len(body["items"]) == 3

    archived, total = await _all_ids(client, headers, "gate=blocked&include_archived=true")
    assert total == 14
    assert world.archived_blocked in archived

    # False is no filter, the same as leaving the parameter out.
    _, unfiltered = await _all_ids(client, headers, "stale=false&kev_due=0")
    assert unfiltered == 125


async def test_another_teams_projects_stay_out_and_a_foreign_team_is_refused_first(
    client: httpx.AsyncClient, db_session: AsyncSession
) -> None:
    world = await _seed(db_session)
    headers = _bearer(world.member_id)

    for query in ("gate=blocked", "kev_due=1", "stale=1"):
        rows, _ = await _all_ids(client, headers, query)
        team_of = await _teams_of(db_session, rows)
        assert team_of <= {world.team_id}, query

    # The authorization check runs before any bucket is computed: the same
    # 403 problem as without a filter, never an empty page that would say the
    # other team has nothing blocked.
    for query in ("", "&gate=blocked", "&kev_due=1", "&stale=1"):
        response = await client.get(
            f"/v1/projects?team_id={world.other_team_id}{query}", headers=headers
        )
        assert response.status_code == 403, (query, response.text)
        assert response.headers["content-type"].startswith("application/problem+json")


async def _teams_of(session: AsyncSession, ids: list[uuid.UUID]) -> set[uuid.UUID]:
    from sqlalchemy import select

    from models import Project

    if not ids:
        return set()
    return set(
        (await session.execute(select(Project.team_id).where(Project.id.in_(ids)))).scalars()
    )


async def test_unknown_gate_value_is_a_validation_problem(
    client: httpx.AsyncClient, db_session: AsyncSession
) -> None:
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    user = await make_user(db_session)
    await make_membership(db_session, user=user, team=team)

    response = await client.get("/v1/projects?gate=passed", headers=_bearer(user.id))
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")

    assert (await client.get("/v1/projects?gate=blocked")).status_code == 401


async def test_filter_queue_projects_pins_the_clock_and_only_narrows(
    db_session: AsyncSession,
) -> None:
    """The service never adds an id it was not given, and ``now`` decides staleness."""
    from services.action_queue_service import STALE_SCAN_DAYS, filter_queue_projects

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    fresh = await make_project(db_session, team=team)
    other = await make_project(db_session, team=team)

    assert await filter_queue_projects(db_session, project_ids=[fresh.id], stale=True) == []
    later = datetime.now(tz=UTC) + timedelta(days=STALE_SCAN_DAYS + 1)
    assert await filter_queue_projects(
        db_session, project_ids=[fresh.id], stale=True, now=later
    ) == [fresh.id]
    assert other.id not in await filter_queue_projects(
        db_session, project_ids=[fresh.id], stale=True, now=later
    )
    assert await filter_queue_projects(db_session, project_ids=[], gate_blocked=True) == []
    assert await filter_queue_projects(db_session, project_ids=[fresh.id, other.id]) == [
        fresh.id,
        other.id,
    ]


@pytest.mark.parametrize("query", ["gate=blocked", "kev_due=1", "stale=1"])
async def test_a_queue_filter_has_a_limit_per_user_and_the_plain_list_has_none(
    client: httpx.AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    query: str,
) -> None:
    monkeypatch.setenv("API_READ_RATE_LIMIT", "2/minute")
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    users = [await make_user(db_session) for _ in range(2)]
    for user in users:
        await make_membership(db_session, user=user, team=team, role="viewer")
    first, second = (_bearer(user.id) for user in users)

    async def get(url: str, headers: dict[str, str]) -> httpx.Response:
        return await client.get(url, headers=headers)

    # Not a filter, so not counted: neither the bare list nor a false value.
    for url in ("/v1/projects", "/v1/projects?q=a", "/v1/projects?kev_due=0&stale=false") * 2:
        assert (await get(url, first)).status_code == 200

    # One budget for the three filters, whatever else the query says.
    assert (await get(f"/v1/projects?{query}", first)).status_code == 200
    assert (await get("/v1/projects?stale=1&q=a", first)).status_code == 200
    refused = await get(f"/v1/projects?{query}&page=2", first)
    assert refused.status_code == 429, refused.text
    assert refused.headers["content-type"].startswith("application/problem+json")
    assert refused.headers["Retry-After"] == "60"
    assert refused.json()["title"] == "Too Many Requests"

    assert (await get("/v1/projects", first)).status_code == 200
    assert (await get(f"/v1/projects?{query}", second)).status_code == 200
    # The dashboard keeps its own count of the same setting.
    assert (await get("/v1/dashboard/action-queue", first)).status_code == 200
