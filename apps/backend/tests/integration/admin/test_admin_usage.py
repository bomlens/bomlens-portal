"""
``GET /v1/admin/usage`` on real PostgreSQL.

Deletion records are made by the code that makes them in production (the
retention task, ``DELETE /v1/scans/{id}``, the group delete). Only the records
of earlier versions, which no code writes any more, are inserted by hand.

The report covers the whole deployment and the database is shared between
tests, so each test puts its scans in a month of its own, centuries back, and
asks for the report as of that month (``now=``).
"""

from __future__ import annotations

import asyncio
import itertools
import random
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from core.security import create_access_token
from models import AuditLog, Organization, Project, Scan, ScanArtifact, User
from schemas.admin_usage import AdminUsageOut, UsageMonth
from scripts import seed_demo
from services import admin_usage_service, scan_service
from services.admin_usage_service import UsageTimeout, get_usage, month_starts
from tasks.scan_retention import scan_retention_task
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _empty_cache() -> None:
    admin_usage_service._cache.clear()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def factory(app):
    from core.db import _ensure_state

    return getattr(app.state, "session_factory", None) or _ensure_state(app)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


#: A year is handed out once, so no two tests share a month or a neighbouring
#: one. Each run takes the next block of years from a sequence in the database,
#: so a later run on the same database does not land on an earlier run's months
#: (until the blocks wrap). The past years matter: a deletion is recorded at the
#: real time, and the report reads only the records later than the months it is
#: asked about.
_BLOCK = 100
_years: Iterator[int]
_far_years: Iterator[int]


async def _next_block() -> int:
    from core.config import database_url

    engine = create_async_engine(database_url())
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("CREATE SEQUENCE IF NOT EXISTS test_usage_year_block")
            )
            return int(
                await connection.scalar(text("SELECT nextval('test_usage_year_block')"))
            )
    finally:
        await engine.dispose()


@pytest.fixture(scope="module", autouse=True)
def _own_years(_migrate_once: None) -> Iterator[None]:
    global _years, _far_years
    block = asyncio.run(_next_block())
    _years = itertools.count(1000 + (block % 10) * _BLOCK, 2)
    _far_years = itertools.count(3000 + (block % 69) * _BLOCK, 2)
    yield
    asyncio.run(_delete_scans_of_other_centuries())


async def _delete_scans_of_other_centuries() -> None:
    """Other files read every scan in the database: a far future one counts as
    recent there, and one of the year 1000 as the oldest."""
    from core.config import database_url

    engine = create_async_engine(database_url())
    try:
        async with engine.begin() as connection:
            await connection.execute(
                delete(Scan).where(
                    or_(
                        Scan.created_at < datetime(1970, 1, 1, tzinfo=UTC),
                        Scan.created_at >= datetime(3000, 1, 1, tzinfo=UTC),
                    )
                )
            )
    finally:
        await engine.dispose()


def _a_month(month: int = 5) -> datetime:
    """The first of a month no other test of this run uses."""
    return datetime(next(_years), month, 1, tzinfo=UTC)


def _a_far_month() -> datetime:
    """The same, later than every deletion record the other tests write."""
    return datetime(next(_far_years), 5, 1, tzinfo=UTC)


async def _project(session: Any, **kwargs: Any) -> Project:
    org = await make_organization(session)
    team = await make_team(session, organization=org)
    return await make_project(session, team=team, **kwargs)


async def _scan(
    session: Any,
    project: Project,
    at: datetime,
    *,
    status: str = "succeeded",
    wait: float | None = 10,
    run: float | None = 100,
    superseded: bool = False,
    metadata: dict[str, object] | None = None,
    kind: str = "source",
    ref: str | None = None,
) -> Scan:
    scan = await make_scan(
        session,
        project=project,
        status=status,
        kind=kind,
        created_at=at,
        ref=ref,
        scan_metadata=metadata,
        superseded_at=datetime.now(UTC) - timedelta(days=30) if superseded else None,
    )
    if wait is not None:
        scan.started_at = at + timedelta(seconds=wait)
        if run is not None:
            scan.completed_at = scan.started_at + timedelta(seconds=run)
        await session.commit()
    return scan


async def _replacement(session: Any, project: Project) -> None:
    """The project's current scan, which the sweep never removes. Made now,
    outside every month the tests ask about."""
    await _scan(session, project, datetime.now(UTC), ref="main")


async def _usage(factory: Any, at: datetime, months: int = 1) -> AdminUsageOut:
    async with factory() as session:
        return await get_usage(session, months=months, now=at + timedelta(days=20))


async def _month(factory: Any, at: datetime) -> UsageMonth:
    return (await _usage(factory, at)).months[-1]


async def _record(factory: Any, scan_id: uuid.UUID) -> dict[str, Any]:
    async with factory() as session:
        diff: dict[str, Any] = (
            await session.execute(
                select(AuditLog.diff).where(
                    AuditLog.target_table == "scans",
                    AuditLog.target_id == str(scan_id),
                    AuditLog.action == "delete",
                )
            )
        ).scalar_one()
    return diff


async def _exists(factory: Any, scan_id: uuid.UUID) -> bool:
    async with factory() as session:
        return await session.get(Scan, scan_id) is not None


# ---------------------------------------------------------------------------
# Counting through deletion
# ---------------------------------------------------------------------------


async def test_reclaimed_successes_keep_the_failure_rate(factory: Any) -> None:
    at = _a_month()
    async with factory() as session:
        project = await _project(session)
        reclaimed = [
            (await _scan(session, project, at, superseded=True, wait=10, run=100)).id
            for _ in range(8)
        ]
        for _ in range(2):
            await _scan(session, project, at, status="failed", wait=30, run=200)
        await _replacement(session, project)

    scan_retention_task()

    assert not any([await _exists(factory, scan_id) for scan_id in reclaimed])
    month = await _month(factory, at)
    assert (month.scans, month.succeeded, month.failed) == (10, 8, 2)
    assert month.failure_rate == pytest.approx(0.2)
    assert month.unverifiable == 0
    assert month.by_kind.source == 10
    # The deleted scans are samples too: the median is theirs, not the
    # two remaining failures'.
    assert (month.wait.samples, month.wait.p50_seconds) == (10, 10)
    assert (month.run.samples, month.run.p50_seconds) == (10, 100)


async def test_superseded_record_keeps_its_keys_and_adds_the_scan(factory: Any) -> None:
    at = _a_month()
    async with factory() as session:
        project = await _project(session)
        scan = await _scan(session, project, at, superseded=True, ref="main")
        await _replacement(session, project)

    scan_retention_task()

    diff = await _record(factory, scan.id)
    assert diff["reason"] == "superseded"
    assert diff["ref"] == "main"
    assert "scan_components" in diff["cascade_deleted"]
    assert (diff["status"], diff["kind"]) == ("succeeded", "source")
    assert datetime.fromisoformat(diff["created_at"]) == at
    assert datetime.fromisoformat(diff["started_at"]) == at + timedelta(seconds=10)
    assert datetime.fromisoformat(diff["completed_at"]) == at + timedelta(seconds=110)


async def test_aged_reclaim_records_a_failed_scan(
    factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = _a_month()
    async with factory() as session:
        project = await _project(session)
        scan = await _scan(session, project, at, status="failed", kind="container")
    monkeypatch.setenv("SCAN_RETENTION_KEEP_LAST", "0")

    scan_retention_task()

    assert not await _exists(factory, scan.id)
    assert (await _record(factory, scan.id))["reason"] == "aged"
    month = await _month(factory, at)
    assert (month.failed, month.unverifiable, month.by_kind.container) == (1, 0, 1)


async def test_delete_route_records_the_scan(client: AsyncClient, factory: Any) -> None:
    at = _a_month()
    async with factory() as session:
        project = await _project(session)
        scan = await _scan(session, project, at, status="cancelled", kind="sbom")
        admin = await make_user(session, is_superuser=True)

    response = await client.delete(f"/v1/scans/{scan.id}", headers=_bearer(admin))
    assert response.status_code == 204, response.text

    diff = await _record(factory, scan.id)
    assert (diff["reason"], diff["status"], diff["kind"]) == ("manual", "cancelled", "sbom")
    month = await _month(factory, at)
    assert (month.scans, month.cancelled, month.unverifiable) == (1, 1, 0)
    assert month.by_kind.sbom == 1
    assert month.failure_rate is None
    # A cancelled run is not a run time.
    assert (month.wait.samples, month.run.samples) == (1, 0)


def _old_record(
    action: str, scan_id: uuid.UUID, at: datetime, diff: dict[str, Any]
) -> AuditLog:
    return AuditLog(
        action=action,
        target_table="scans",
        target_id=str(scan_id),
        created_at=at,
        diff=diff,
    )


async def test_records_without_status_are_not_guessed(factory: Any) -> None:
    at = _a_month()
    superseded, aged = uuid.uuid4(), uuid.uuid4()
    async with factory() as session:
        for scan_id, reason in ((superseded, "superseded"), (aged, "aged")):
            session.add(_old_record("create", scan_id, at, {"kind": "container"}))
            session.add(
                _old_record("delete", scan_id, at + timedelta(days=200), {"reason": reason})
            )
        await session.commit()

    month = await _month(factory, at)
    assert (month.scans, month.succeeded, month.failed, month.unverifiable) == (2, 1, 0, 1)
    assert month.by_kind.container == 2
    assert month.failure_rate == 0
    assert month.incomplete is True


async def test_a_deletion_with_no_creation_time_is_counted_apart(factory: Any) -> None:
    at = _a_month()
    before = (await _usage(factory, at)).undated_deleted_scans
    async with factory() as session:
        session.add(
            _old_record("delete", uuid.uuid4(), at + timedelta(days=5), {"reason": "manual"})
        )
        await session.commit()

    report = await _usage(factory, at)
    assert report.undated_deleted_scans == before + 1
    assert report.months[-1].scans == 0
    assert report.months[-1].incomplete is True


async def test_a_month_before_nothing_was_deleted_is_complete(factory: Any) -> None:
    # Deletions of other tests are all dated after these scans, so take a
    # month later than anything this module deletes.
    at = _a_far_month()
    async with factory() as session:
        await _scan(session, await _project(session), at, status="failed")

    month = await _month(factory, at)
    assert (month.failed, month.failure_rate, month.incomplete) == (1, 1.0, False)


async def test_an_unverifiable_scan_alone_marks_the_month(factory: Any) -> None:
    # A month after every deletion here, so no undated one can reach it.
    at = _a_far_month()
    async with factory() as session:
        session.add(_old_record("create", uuid.uuid4(), at, {"kind": "source"}))
        await session.flush()
        report = await get_usage(session, months=1, now=at + timedelta(days=20))
        # Never committed: other tests take the newest audit row to be their
        # own, and this one is dated centuries ahead.
        await session.rollback()

    month = report.months[-1]
    assert (month.unverifiable, month.incomplete) == (1, True)


async def test_scans_that_went_with_their_group_are_unverifiable(
    client: AsyncClient, factory: Any
) -> None:
    now = datetime.now(UTC)
    async with factory() as session:
        project = await _project(session, archived=True)
        scan = await make_scan(session, project=project, status="succeeded")
        admin = await make_user(session, is_superuser=True)
        before = (await get_usage(session, months=1, now=now)).months[-1]

    response = await client.delete(f"/v1/admin/teams/{project.team_id}", headers=_bearer(admin))
    assert response.status_code == 204, response.text
    assert not await _exists(factory, scan.id)

    async with factory() as session:
        after = (await get_usage(session, months=1, now=now)).months[-1]
    assert after.scans == before.scans
    assert after.succeeded == before.succeeded - 1
    assert after.unverifiable == before.unverifiable + 1
    assert after.incomplete is True


# ---------------------------------------------------------------------------
# Months, rates and durations
# ---------------------------------------------------------------------------


def test_month_starts_cross_a_year() -> None:
    starts = month_starts(datetime(2026, 2, 28, 23, 0, tzinfo=UTC), 3)
    assert [s.strftime("%Y-%m-%d") for s in starts] == [
        "2025-12-01",
        "2026-01-01",
        "2026-02-01",
    ]


async def test_months_are_utc_whatever_the_session_time_zone(factory: Any) -> None:
    march = _a_month(month=3)
    async with factory() as session:
        project = await _project(session)
        await _scan(session, project, march - timedelta(minutes=30))
        await _scan(session, project, march + timedelta(minutes=30))
        await _scan(session, project, march + timedelta(minutes=40))

    async with factory() as session:
        # UTC+9: the February scan is in March there.
        await session.execute(text("SET LOCAL TIME ZONE 'Asia/Seoul'"))
        report = await get_usage(session, months=2, now=march + timedelta(days=3))

    assert [m.month for m in report.months] == [
        (march - timedelta(days=1)).strftime("%Y-%m"),
        march.strftime("%Y-%m"),
    ]
    assert [m.scans for m in report.months] == [1, 2]
    assert [m.in_progress for m in report.months] == [False, True]


async def test_rate_and_durations_leave_out_what_has_not_finished(factory: Any) -> None:
    at = _a_month()
    async with factory() as session:
        project = await _project(session)
        await _scan(session, project, at, wait=10, run=100)
        await _scan(session, project, at, status="failed", wait=20, run=300)
        await _scan(session, project, at, status="cancelled", wait=60, run=1)
        await _scan(session, project, at, status="running", wait=30, run=None)
        await _scan(
            session, await _project(session), at, status="queued", wait=None, run=None
        )
        # Times that run backwards are not samples.
        await _scan(session, project, at, wait=-5, run=-1)

    month = await _month(factory, at)
    assert (month.succeeded, month.failed, month.cancelled, month.unfinished) == (2, 1, 1, 2)
    assert month.failure_rate == pytest.approx(1 / 3)
    assert month.wait.samples == 4
    assert month.wait.p50_seconds == 25
    assert month.wait.p95_seconds == pytest.approx(55.5)
    assert (month.run.samples, month.run.p50_seconds) == (2, 200)


async def test_a_month_with_no_scans_has_no_rate_and_no_percentiles(factory: Any) -> None:
    month = await _month(factory, _a_month())
    assert (month.scans, month.failure_rate) == (0, None)
    assert (month.wait.samples, month.wait.p50_seconds) == (0, None)
    assert (month.run.samples, month.run.p95_seconds) == (0, None)


async def test_stages_skip_open_backwards_and_malformed_windows(factory: Any) -> None:
    at = _a_month()
    stage = f"stage-{uuid.uuid4().hex}"
    other = f"open-{uuid.uuid4().hex}"

    def window(begin: str, end: str | None) -> dict[str, object]:
        entry: dict[str, object] = {"started_at": begin}
        if end is not None:
            entry["ended_at"] = end
        return entry

    async with factory() as session:
        project = await _project(session)
        for end in ("2026-01-01T00:00:10Z", "2026-01-01T00:00:30Z"):
            await _scan(
                session,
                project,
                at,
                metadata={"stage_timings": {stage: window("2026-01-01T00:00:00Z", end)}},
            )
        for bad in (
            window("2026-01-01T00:00:00Z", None),
            window("2026-01-01T00:00:09Z", "2026-01-01T00:00:01Z"),
            window("2026-01-01T00:00:00Z", "2026-13-99T00:00:00Z"),
            window("-infinity", "2026-01-01T00:00:01Z"),
        ):
            await _scan(session, project, at, metadata={"stage_timings": {other: bad}})
        await _scan(session, project, at, metadata={"stage_timings": "not an object"})
        # Never started: what it holds is what the request put there.
        await _scan(
            session,
            await _project(session),
            at,
            status="queued",
            wait=None,
            metadata={
                "stage_timings": {
                    stage: window("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
                }
            },
        )

    stages = {s.stage: s for s in (await _usage(factory, at)).stages}
    assert (stages[stage].samples, stages[stage].p50_seconds) == (2, 20)
    assert other not in stages


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------


async def test_projects_are_ranked_by_recorded_size(factory: Any) -> None:
    big = 10**15 + random.randint(0, 10**9)
    async with factory() as session:
        small_project = await _project(session)
        big_project = await _project(session, archived=True)
        for project, sizes in ((small_project, [big - 1]), (big_project, [big, None, None])):
            scan = await make_scan(session, project=project, status="succeeded")
            await make_scan(session, project=project, status="failed")
            for size in sizes:
                session.add(
                    ScanArtifact(
                        scan_id=scan.id, kind="sbom", storage_path="/x", byte_size=size
                    )
                )
        await session.commit()

    try:
        projects = (await _usage(factory, datetime.now(UTC))).projects
        ids = [p.project_id for p in projects]
        assert ids.index(big_project.id) < ids.index(small_project.id)
        assert len(projects) <= 20
        row = projects[ids.index(big_project.id)]
        assert (row.artifact_bytes, row.artifacts, row.unsized_artifacts) == (big, 3, 2)
        assert (row.scans, row.archived) == (2, True)
        assert projects[ids.index(small_project.id)].archived is False
    finally:
        async with factory() as session:
            for project in (big_project, small_project):
                await session.execute(
                    text("DELETE FROM projects WHERE id = :id"), {"id": project.id}
                )
            await session.commit()


# ---------------------------------------------------------------------------
# Route: access, parameters, demo, time limit
# ---------------------------------------------------------------------------


async def _member(factory: Any, role: str) -> User:
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role=role)
    return user


@pytest.mark.parametrize("query", ["", "?months=99", "?months=abc"])
@pytest.mark.parametrize("role", [None, "developer", "group_admin"])
async def test_others_are_refused_before_the_query_is_judged(
    client: AsyncClient, factory: Any, role: str | None, query: str
) -> None:
    headers = _bearer(await _member(factory, role)) if role else {}
    response = await client.get(f"/v1/admin/usage{query}", headers=headers)
    assert response.status_code == (404 if role else 401), response.text
    assert response.headers["content-type"].startswith("application/problem+json")


async def test_super_admin_reads_six_months_by_default(
    client: AsyncClient, factory: Any
) -> None:
    async with factory() as session:
        admin = await make_user(session, is_superuser=True)

    response = await client.get("/v1/admin/usage", headers=_bearer(admin))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["timezone"] == "UTC"
    assert len(body["months"]) == 6
    assert [m["in_progress"] for m in body["months"]] == [False] * 5 + [True]
    assert body["months"][-1]["month"] == datetime.now(UTC).strftime("%Y-%m")

    for months, status in ((1, 200), (12, 200), (0, 422), (13, 422)):
        response = await client.get(
            f"/v1/admin/usage?months={months}", headers=_bearer(admin)
        )
        assert response.status_code == status, (months, response.text)


async def test_demo_counts_the_demo_organisation_only(
    factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = _a_month()
    stage = f"stage-{uuid.uuid4().hex}"
    metadata: dict[str, object] = {
        "stage_timings": {
            stage: {
                "started_at": "2026-01-01T00:00:00Z",
                "ended_at": "2026-01-01T00:00:01Z",
            }
        }
    }
    big = 10**16
    # The demo organisation as the seed makes it: a bare one left behind would
    # make the seed, in another test, take it for an already seeded database.
    monkeypatch.setenv("APP_ENV", "demo")
    await seed_demo._seed(demo_only=True)
    async with factory() as session:
        demo = (
            await session.execute(
                select(Organization).where(Organization.slug == seed_demo._DEMO_ORG_SLUG)
            )
        ).scalar_one()
        inside = await make_project(
            session, team=await make_team(session, organization=demo)
        )
        outside = await _project(session)
        for project in (inside, outside):
            scan = await _scan(session, project, at, metadata=metadata)
            session.add(
                ScanArtifact(scan_id=scan.id, kind="sbom", storage_path="/x", byte_size=big)
            )
            gone = uuid.uuid4()
            for row in (
                _old_record("create", gone, at, {"kind": "source"}),
                _old_record(
                    "delete",
                    uuid.uuid4(),
                    at,
                    {"status": "failed", "created_at": at.isoformat()},
                ),
                _old_record("delete", uuid.uuid4(), at, {"reason": "manual"}),
            ):
                row.team_id = project.team_id
                session.add(row)
        await session.commit()

    try:
        everyone = await _usage(factory, at)
        monkeypatch.setenv("DEMO_READ_ONLY", "true")
        demo_only = await _usage(factory, at)

        # Both organisations have a scan, a vanished one, a deleted one and
        # an undated one.
        assert everyone.months[-1].scans == 6
        assert demo_only.months[-1].scans == 3
        assert demo_only.undated_deleted_scans < everyone.undated_deleted_scans
        assert {s.stage: s.samples for s in demo_only.stages}[stage] == 1
        ids = {p.project_id for p in demo_only.projects}
        assert inside.id in ids
        assert outside.id not in ids
    finally:
        async with factory() as session:
            for project in (inside, outside):
                await session.execute(
                    text("DELETE FROM projects WHERE id = :id"), {"id": project.id}
                )
            await session.commit()


async def test_a_slow_statement_ends_as_503(
    client: AsyncClient, factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_usage_service, "STATEMENT_TIMEOUT_MS", 200)
    async with factory() as session:
        admin = await make_user(session, is_superuser=True)

    async with factory() as locker:
        await locker.execute(text("LOCK TABLE scan_artifacts IN ACCESS EXCLUSIVE MODE"))
        async with factory() as session:
            with pytest.raises(UsageTimeout):
                await get_usage(session, months=1)
        response = await client.get("/v1/admin/usage?months=1", headers=_bearer(admin))
        await locker.rollback()

    assert response.status_code == 503, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["type"] == admin_usage_service.USAGE_TIMEOUT_TYPE


async def test_only_a_slow_report_is_answered_again(
    factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def read() -> AdminUsageOut:
        async with factory() as session:
            return await get_usage(session, months=2)

    assert (await read()).generated_at != (await read()).generated_at

    monkeypatch.setattr(admin_usage_service, "CACHE_AFTER_SECONDS", 0.0)
    first = await read()
    assert (await read()).generated_at == first.generated_at
    # Demo mode reads other rows, so it has its own entry.
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    assert (await read()).generated_at != first.generated_at
    monkeypatch.delenv("DEMO_READ_ONLY")

    monkeypatch.setattr(admin_usage_service, "CACHE_SECONDS", -1.0)
    admin_usage_service._cache.clear()
    first = await read()
    assert (await read()).generated_at != first.generated_at


async def _delete_records(factory: Any, scan_id: uuid.UUID) -> int:
    async with factory() as session:
        count: int = (
            await session.execute(
                select(func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.target_table == "scans",
                    AuditLog.target_id == str(scan_id),
                    AuditLog.action == "delete",
                )
            )
        ).scalar_one()
    return count


async def test_two_deletes_of_one_scan_leave_one_record(
    client: AsyncClient, factory: Any
) -> None:
    at = _a_month()
    async with factory() as session:
        project = await _project(session)
        admin = await make_user(session, is_superuser=True)
        ids = [(await _scan(session, project, at, status="failed")).id for _ in range(5)]

    for scan_id in ids:
        responses = await asyncio.gather(
            *[client.delete(f"/v1/scans/{scan_id}", headers=_bearer(admin)) for _ in range(2)]
        )
        assert sorted(r.status_code for r in responses) == [204, 404]
        assert await _delete_records(factory, scan_id) == 1

    month = await _month(factory, at)
    assert (month.scans, month.failed) == (5, 5)


async def test_delete_against_retention_leaves_one_record(
    client: AsyncClient, factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = _a_month()
    monkeypatch.setenv("SCAN_RETENTION_KEEP_LAST", "0")
    async with factory() as session:
        project = await _project(session)
        admin = await make_user(session, is_superuser=True)
        scan = await _scan(session, project, at, superseded=True)
        await _replacement(session, project)
    count_children = scan_service._scan_child_counts

    async def sweep_first(session: Any, scan_id: uuid.UUID) -> dict[str, int]:
        # The request has read the scan; the sweep now takes it and commits.
        await asyncio.get_running_loop().run_in_executor(None, scan_retention_task)
        return await count_children(session, scan_id)

    monkeypatch.setattr(scan_service, "_scan_child_counts", sweep_first)
    response = await client.delete(f"/v1/scans/{scan.id}", headers=_bearer(admin))

    assert response.status_code == 404
    assert await _delete_records(factory, scan.id) == 1
    assert (await _record(factory, scan.id))["reason"] == "superseded"
    assert (await _month(factory, at)).scans == 1


async def test_duplicates_already_written_count_once(factory: Any) -> None:
    at = _a_month()
    twice, mixed, partly = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    new = {"status": "failed", "created_at": at.isoformat()}
    async with factory() as session:
        for scan_id, diff in (
            (twice, new),
            (twice, new),
            (mixed, {"reason": "manual"}),
            (mixed, {"reason": "superseded"}),
            (partly, {"reason": "superseded"}),
            (partly, new),
        ):
            session.add(_old_record("delete", scan_id, at, diff))
        for scan_id in (mixed, partly):
            session.add(_old_record("create", scan_id, at, {"kind": "source"}))
        await session.commit()

    month = await _month(factory, at)
    assert (month.scans, month.failed, month.succeeded, month.unverifiable) == (3, 2, 1, 0)


async def _purged_months(
    factory: Any, *, installed: datetime, cutoff: datetime, now: datetime
) -> list[tuple[str, bool]]:
    """The report after the documented purge, undone again afterwards."""
    async with factory() as session:
        await session.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER USER"))
        # Also the records other tests date after this report's moment.
        await session.execute(
            text("DELETE FROM audit_logs WHERE created_at < :cutoff OR created_at > :now"),
            {"cutoff": cutoff, "now": now},
        )
        await session.execute(text("UPDATE organizations SET created_at = :at"), {"at": installed})
        session.add(_old_record("update", uuid.uuid4(), cutoff + timedelta(hours=1), {}))
        await session.flush()
        report = await get_usage(session, months=4, now=now)
        await session.rollback()
    return [(m.month[5:], m.incomplete) for m in report.months]


async def test_months_before_the_oldest_audit_row_are_incomplete(factory: Any) -> None:
    async with factory() as session:
        await _project(session)  # an organisation to have been installed
    year = next(_years)
    now = datetime(year, 6, 15, tzinfo=UTC)

    purged = await _purged_months(
        factory,
        installed=datetime(year, 4, 10, tzinfo=UTC),
        cutoff=datetime(year, 5, 20, tzinfo=UTC),
        now=now,
    )
    # March is before the installation: empty, not incomplete. June is after the
    # cutoff.
    assert purged == [("03", False), ("04", True), ("05", True), ("06", False)]

    # A new install: its first record is within a week of the installation.
    fresh = await _purged_months(
        factory,
        installed=datetime(year, 4, 10, tzinfo=UTC),
        cutoff=datetime(year, 4, 15, tzinfo=UTC),
        now=now,
    )
    assert fresh == [("03", False), ("04", False), ("05", False), ("06", False)]

    # Past the week, the days with no record are records that were removed.
    late = await _purged_months(
        factory,
        installed=datetime(year, 4, 10, tzinfo=UTC),
        cutoff=datetime(year, 4, 18, tzinfo=UTC),
        now=now,
    )
    assert late == [("03", False), ("04", True), ("05", False), ("06", False)]

    # The leeway is for the installation, not for the start of a month: rows
    # removed up to the first hours of May leave May incomplete.
    early_may = await _purged_months(
        factory,
        installed=datetime(year, 1, 10, tzinfo=UTC),
        cutoff=datetime(year, 5, 1, 6, tzinfo=UTC),
        now=now,
    )
    assert early_may == [("03", True), ("04", True), ("05", True), ("06", False)]


async def test_the_demo_seed_gives_the_report_something_to_show(
    factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", "demo")
    # The seed leaves its marked rows alone once written, and the scan an earlier
    # run's creation row names may be gone.
    async with factory() as session:
        await session.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER USER"))
        await session.execute(
            text("DELETE FROM audit_logs WHERE diff->>'seed_baseline' IS NOT NULL")
        )
        await session.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER USER"))
        await session.commit()
    await seed_demo._seed()

    async with factory() as session:
        rows = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "scans",
                    AuditLog.diff["seed_baseline"].astext.is_not(None),
                )
            )
        ).scalars()
        baseline = list(rows)
        removals = [row.diff for row in baseline if row.action == "delete"]
        (creation,) = [row for row in baseline if row.action == "create"]
        assert await session.get(Scan, uuid.UUID(creation.target_id)) is not None
        scans = (
            await session.execute(
                select(Scan).where(Scan.scan_metadata["seeded_demo"].astext == "true")
            )
        ).scalars()
        seeded = list(scans)
        sized = set(
            (
                await session.execute(
                    select(ScanArtifact.scan_id).where(
                        ScanArtifact.byte_size.is_not(None)
                    )
                )
            ).scalars()
        )

    assert len(removals) == 2
    for diff in removals:
        assert diff is not None
        assert {"status", "kind", "created_at", "started_at", "completed_at"} <= set(diff)
    assert seeded
    for scan in seeded:
        assert set(scan.scan_metadata["stage_timings"]) == {"prep", "scancode"}
        assert scan.id in sized


async def test_each_period_has_its_own_kept_report(
    factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_usage_service, "CACHE_AFTER_SECONDS", 0.0)
    for months in (2, 4):
        async with factory() as session:
            assert len((await get_usage(session, months=months)).months) == months


async def test_the_time_limit_ends_with_the_transaction(factory: Any) -> None:
    # Not ``jit``: asyncpg switches it off and back around type introspection,
    # and inside this transaction that leaves it off until a rollback, which is
    # how a request's session ends.
    setting = text("SELECT current_setting('statement_timeout')")
    async with factory() as probe:
        engine = probe.bind
    # One connection throughout: another from the pool would not show what
    # this one was left with.
    async with engine.connect() as connection:
        session = AsyncSession(bind=connection, expire_on_commit=False)
        before = (await session.execute(setting)).scalar_one()
        await session.commit()
        await get_usage(session, months=1)
        during = (await session.execute(setting)).scalar_one()
        # A commit, not a rollback: a session-wide setting would outlive it.
        await session.commit()
        after = (await session.execute(setting)).scalar_one()
        await session.close()

    assert during == "5s"
    assert after == before


async def test_stages_are_read_from_the_recent_months_only(factory: Any) -> None:
    at = _a_month(month=8)
    old, recent = (f"stage-{uuid.uuid4().hex}" for _ in range(2))
    async with factory() as session:
        project = await _project(session)
        for name, month in ((old, 5), (recent, 6)):
            window = {
                "started_at": "2026-01-01T00:00:00Z",
                "ended_at": "2026-01-01T00:00:01Z",
            }
            await _scan(
                session,
                project,
                at.replace(month=month),
                metadata={"stage_timings": {name: window}},
            )

    report = await _usage(factory, at, months=6)

    names = {s.stage for s in report.stages}
    assert report.stage_months == 3
    assert recent in names
    assert old not in names
    assert (await _usage(factory, at, months=2)).stage_months == 2
