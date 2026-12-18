# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-05b: the list and comparison read sites read the verdict through
the accessor.

The sites and their modes (``services.sca_verdict.SITE_READ_MODES``):

* the release diff compares two fixed snapshots, so it reads ``scan_pinned``;
* the inventory impact list, the finding search and the remediation dry run
  answer for each project's current scan, so they read ``current``;
* the upgrade clusters read ``current`` for the project's work now and
  ``scan_pinned`` when a past scan is pinned with ``?scan_id=``, as the build
  gate reads that scan.

The world is ``_sca_verdict_world``'s (captured Trivy output, rows linked to
identity rows: axios and minimist resolved automatically, lodash 0
``not_affected`` by a person, lodash 1 unlinked). Each site is checked in its
own mode and the other, for a fixed statement count, and, where it serves an
API, for the order of its refusals. Since migration 0117 (stage 2b-17) there
is no state before the cutover to compare with.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.security import create_access_token
from models import User
from services import (
    inventory_service,
    project_diff_service,
    remediation_service,
    search_results_service,
    upgrade_cluster_service,
)
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import (
    AXIOS,
    POST_OPEN,
    State,
    StatementCounter,
    World,
    after_cutover,
    pin_mode,
)

pytestmark = pytest.mark.integration

PINNED = "scan_pinned"
CURRENT = "current"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def session(db_factory: async_sessionmaker[Any]) -> AsyncIterator[AsyncSession]:
    async with db_factory() as s:
        yield s


@pytest.fixture
def counter(db_factory: async_sessionmaker[Any]) -> Iterator[tuple[StatementCounter, Any]]:
    yield StatementCounter(), db_factory.kw["bind"].sync_engine


def _status_by_key(state: State, items: list[Any], id_attr: str = "finding_id") -> dict[Any, str]:
    by_id = {vid: key for key, vid in state.rows.items()}
    return {by_id[getattr(item, id_attr)]: item.status for item in items}


def _expected_statuses(state: State, *, mode: str) -> dict[Any, str]:
    """What each row of the scan reads, counted from the decisions."""
    expected = {key: "new" for key in state.rows}
    if mode == CURRENT:
        for key in state.axios + state.minimist:
            expected[key] = "fixed"
    expected[state.lodash[0]] = "not_affected"
    return expected


# ---------------------------------------------------------------------------
# Inventory: which projects a CVE affects (current)
# ---------------------------------------------------------------------------


async def _impact(session: AsyncSession, state: State, key: Any) -> dict[Any, str]:
    result = await inventory_service.list_vulnerability_impact(
        session, actor=state.world.actor, external_id=key[0]
    )
    return _status_by_key(state, result.items)


async def test_inventory_status_is_the_current_one_after_the_cutover(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = after_cutover(world)
    # Resolved on the default branch; a person's verdict; the unlinked row,
    # whose snapshot ``not_affected`` is no longer the truth.
    picks = {state.axios[0]: "fixed", state.lodash[0]: "not_affected", state.lodash[1]: "new"}
    for key, status in picks.items():
        assert await _impact(session, state, key) == {key: status}
    pin_mode(monkeypatch, inventory_service, PINNED)
    assert await _impact(session, state, state.axios[0]) == {state.axios[0]: "new"}


# ---------------------------------------------------------------------------
# Search (current)
# ---------------------------------------------------------------------------


async def _search(
    session: AsyncSession, state: State, *, status: list[str] | None = None
) -> tuple[dict[Any, str], dict[str, int], int]:
    page = await search_results_service.search_results(
        session,
        actor=state.world.actor,
        kind="vulnerabilities",
        q=state.world.suffix,
        size=100,
        status=status,
    )
    statuses = _status_by_key(state, page.items_vulnerabilities)
    facets = {bucket.value: bucket.count for bucket in page.facets.get("status", [])}
    return statuses, facets, page.total


async def test_search_shows_and_filters_the_current_status(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = after_cutover(world)
    statuses, facets, _ = await _search(session, state)
    assert statuses == _expected_statuses(state, mode=CURRENT)
    assert facets == {"fixed": 27, "new": 6, "not_affected": 1}
    fixed, _, total = await _search(session, state, status=["fixed"])
    assert set(fixed) == set(state.axios + state.minimist) and total == 27
    pin_mode(monkeypatch, search_results_service, PINNED)
    statuses, facets, _ = await _search(session, state)
    assert statuses == _expected_statuses(state, mode=PINNED)
    assert facets == {"new": 33, "not_affected": 1}


# ---------------------------------------------------------------------------
# Remediation dry run (current)
# ---------------------------------------------------------------------------


async def _recommended(session: AsyncSession, state: State) -> set[str]:
    recs = await remediation_service._npm_recommendations_for_scan(session, scan_id=state.scan_id)
    return set(recs)


async def test_remediation_does_not_upgrade_what_the_default_branch_resolved(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = after_cutover(world)
    assert await _recommended(session, state) == set()
    pin_mode(monkeypatch, remediation_service, PINNED)
    assert await _recommended(session, state) == {"axios", "minimist"}


# ---------------------------------------------------------------------------
# Upgrade clusters (current, or scan_pinned for a pinned scan)
# ---------------------------------------------------------------------------


async def _clusters(
    session: AsyncSession, state: State, *, pinned: bool
) -> tuple[int, dict[str, int], dict[Any, str]]:
    result = await upgrade_cluster_service.list_upgrade_clusters(
        session,
        project_id=state.world.project.id,
        actor=state.world.actor,
        snapshot_scan_id=state.scan_id if pinned else None,
        limit=50,
    )
    assert result.scan_id == state.scan_id
    counts = {c["component_name"]: c["finding_count"] for c in result.clusters}
    statuses = {f["finding_id"]: f["status"] for c in result.clusters for f in c["findings"]}
    by_id = {vid: key for key, vid in state.rows.items()}
    return result.total_findings, counts, {by_id[fid]: s for fid, s in statuses.items()}


async def test_upgrade_clusters_now_leave_out_what_the_default_branch_resolved(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    total, counts, statuses = await _clusters(session, state, pinned=False)
    assert total == POST_OPEN[CURRENT]
    assert counts == {"lodash": 6}
    assert statuses[state.lodash[1]] == "new"  # unlinked, open


async def test_upgrade_clusters_of_a_pinned_scan_keep_what_it_has(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pinned scan is a past snapshot: the default branch resolving axios
    does not take it out of the clusters of a scan that has it."""
    state = after_cutover(world)
    total, counts, _ = await _clusters(session, state, pinned=True)
    assert total == POST_OPEN[PINNED]
    assert counts == {"axios": 25, "lodash": 6, "minimist": 2}
    pin_mode(monkeypatch, upgrade_cluster_service, CURRENT)
    total, counts, _ = await _clusters(session, state, pinned=True)
    assert total == POST_OPEN[CURRENT]


# ---------------------------------------------------------------------------
# Release diff (scan_pinned)
# ---------------------------------------------------------------------------


def _release_pair(world: World, build: Any) -> tuple[State, uuid.UUID]:
    """v1 has axios 0.21.0; v2 upgraded it away (the report without axios)."""
    now = datetime.now(tz=UTC)
    v1 = build(world, created_at=now - timedelta(days=3))
    v2 = world.scan(ref="main", created_at=now - timedelta(days=1))
    world.persist(v2, drop={AXIOS})
    return v1, v2


async def _diff(session: AsyncSession, world: World, base: uuid.UUID, target: uuid.UUID) -> Any:
    return await project_diff_service.diff_release_snapshots(
        session,
        project_id=world.project.id,
        actor=world.actor,
        base_scan_id=base,
        target_scan_id=target,
    )


def _cves(entries: list[dict[str, Any]]) -> set[str]:
    return {entry["cve_id"] for entry in entries}


async def test_diff_does_not_see_the_automatic_resolution(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan 8: v1..v2 compares two snapshots. axios was resolved on the
    default branch, which in ``current`` would make v1 look as if it never
    had it open, and the upgrade would resolve nothing."""
    v1, v2 = _release_pair(world, after_cutover)
    diff = await _diff(session, world, v1.scan_id, v2)
    assert _cves(diff["vulnerabilities"]["resolved"]) == {k[0] for k in v1.axios}
    assert diff["vulnerabilities"]["introduced"] == []
    pin_mode(monkeypatch, project_diff_service, CURRENT)
    diff = await _diff(session, world, v1.scan_id, v2)
    assert diff["vulnerabilities"]["resolved"] == []


async def test_diff_shows_a_persons_verdict_on_both_sides(
    world: World, session: AsyncSession
) -> None:
    """D2b-12: a person's verdict is one per finding on a cut-over pair, so
    suppressing a lodash finding now closes it in v1 and v2 alike and the
    diff does not report it either way."""
    v1, v2 = _release_pair(world, after_cutover)
    cve = v1.lodash[3][0]

    async def open_on_each_side() -> tuple[bool, bool]:
        base = await project_diff_service._open_findings_by_key(session, scan_id=v1.scan_id)
        target = await project_diff_service._open_findings_by_key(session, scan_id=v2)
        return (
            cve in {f["cve_id"] for f in base.values()},
            cve in {f["cve_id"] for f in target.values()},
        )

    assert await open_on_each_side() == (True, True)
    world.set_finding(v1.identities[v1.lodash[3]], verdict_status="suppressed")
    assert await open_on_each_side() == (False, False)
    diff = await _diff(session, world, v1.scan_id, v2)
    assert cve not in _cves(diff["vulnerabilities"]["resolved"])
    assert cve not in _cves(diff["vulnerabilities"]["introduced"])


# ---------------------------------------------------------------------------
# Statement counts: fixed, and the same before and after the cutover
# ---------------------------------------------------------------------------


async def _count_each(
    session: AsyncSession, state: State, v2: uuid.UUID, count: StatementCounter, engine: Any
) -> dict[str, int]:
    world, actor, project_id = state.world, state.world.actor, state.world.project.id
    calls = {
        "inventory": lambda: inventory_service.list_vulnerability_impact(
            session, actor=actor, external_id=state.lodash[2][0]
        ),
        "search": lambda: search_results_service.search_results(
            session, actor=actor, kind="vulnerabilities", q=world.suffix, size=100
        ),
        "remediation": lambda: remediation_service._npm_recommendations_for_scan(
            session, scan_id=v2
        ),
        "clusters": lambda: upgrade_cluster_service.list_upgrade_clusters(
            session, project_id=project_id, actor=actor, limit=50
        ),
        "diff": lambda: project_diff_service._open_findings_by_key(session, scan_id=v2),
    }
    counts: dict[str, int] = {}
    for name, call in calls.items():
        with count.watching(engine):
            await call()
        counts[name] = count.count
    return counts


async def test_statement_counts_stay_fixed(
    world: World, session: AsyncSession, counter: tuple[StatementCounter, Any]
) -> None:
    count, engine = counter
    w1, w2 = _release_pair(world, after_cutover)
    after = await _count_each(session, w1, w2, count, engine)
    # The reads plus the project, scope and scan lookups around them; none
    # grows with the findings (the view is a subquery, not a statement).
    assert after == {"inventory": 3, "search": 5, "remediation": 1, "clusters": 7, "diff": 1}


# ---------------------------------------------------------------------------
# The APIs over these sites: refusals in order
# ---------------------------------------------------------------------------


@pytest.fixture
def app() -> Any:
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app: Any) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


@pytest.mark.parametrize("who", ["member", "stranger"])
@pytest.mark.parametrize("scan", ["latest", "pinned", "unknown"])
async def test_upgrade_clusters_api_refuses_in_order(
    world: World, client: AsyncClient, who: str, scan: str
) -> None:
    """A missing project is 404 for anyone; a stranger is refused (403)
    before the pinned scan is looked at, so an unknown scan id tells a
    stranger nothing; a member gets the snapshot's 404. There is no state
    answer (409) on this read."""
    state = after_cutover(world)
    user = world.member if who == "member" else world.stranger
    params = {
        "latest": {},
        "pinned": {"scan_id": str(state.scan_id)},
        "unknown": {"scan_id": str(uuid.uuid4())},
    }[scan]
    url = f"/v1/projects/{world.project.id}/vulnerabilities/upgrade-clusters"
    response = await client.get(url, params=params, headers=_bearer(user))
    if who == "stranger":
        assert response.status_code == 403, response.text
    elif scan == "unknown":
        assert response.status_code == 404, response.text
    else:
        assert response.status_code == 200, response.text
        expected = {"latest": POST_OPEN[CURRENT], "pinned": POST_OPEN[PINNED]}[scan]
        assert response.json()["total_findings"] == expected
    if response.status_code != 200:
        assert response.headers["content-type"].startswith("application/problem+json")
    missing = await client.get(
        f"/v1/projects/{uuid.uuid4()}/vulnerabilities/upgrade-clusters",
        params=params,
        headers=_bearer(user),
    )
    assert missing.status_code == 404


@pytest.mark.parametrize("who", ["member", "stranger"])
@pytest.mark.parametrize("base", ["v1", "unknown"])
async def test_diff_api_refuses_in_order(
    world: World, client: AsyncClient, who: str, base: str
) -> None:
    """The diff validates both anchors first (404, the same for a stranger,
    so a probe learns nothing), then membership (403). The diff has no state
    answer (409)."""
    v1, v2 = _release_pair(world, (after_cutover))
    user = world.member if who == "member" else world.stranger
    base_id = v1.scan_id if base == "v1" else uuid.uuid4()
    response = await client.get(
        f"/v1/projects/{world.project.id}/diff",
        params={"base": str(base_id), "target": str(v2)},
        headers=_bearer(user),
    )
    if base == "unknown":
        assert response.status_code == 404, response.text
    elif who == "stranger":
        assert response.status_code == 403, response.text
    else:
        assert response.status_code == 200, response.text
        resolved = {e["cve_id"] for e in response.json()["vulnerabilities"]["resolved"]}
        expected = v1.axios
        assert resolved == {k[0] for k in expected}
    if response.status_code != 200:
        assert response.headers["content-type"].startswith("application/problem+json")
