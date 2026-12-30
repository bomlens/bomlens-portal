# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-05a: the aggregate read sites read the verdict through the accessor.

The sites and their modes (``services.sca_verdict.SITE_READ_MODES``):

* the self-scan run record and the trend series answer for a scan, so they
  read ``scan_pinned``;
* the action queue's gate-blocked inputs (open criticals, EPSS) read
  ``scan_pinned`` too, because the bucket lists the builds the gate blocks;
  its KEV deadline bucket reads ``current``;
* the metrics endpoint and the ISO/IEC 18974 evidence read ``current``.

Every test builds one world from captured Trivy output (see
``_sca_verdict_world``) and checks two things. Since migration 0117 (stage
2b-17) the scan rows hold no verdict, so there is no state before the
cutover to compare with.

The site follows its mode: on the default branch axios and minimist were
resolved automatically, a person decided one lodash finding
``not_affected``, and one lodash row was left unlinked (it reads ``new``).
``scan_pinned`` still counts the automatically resolved findings (plan 8,
the counterexample: a scan that has the old version stays exposed), and
``current`` does not. Pinning the other mode gives the other answer, which
shows the pin (and so the parity check) reaches the query.

The statement count of each site is fixed: the view adds no statement, and
the count does not grow with the rows.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from models import Scan
from services import (
    action_queue_service,
    dashboard_trends_service,
    iso18974_evidence_service,
    metrics_service,
    policy_gate,
    security_check_self_scan,
)
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import (
    CRITICAL,
    PERSON_ANALYZED_AT,
    POST_OPEN,
    Key,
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
    engine = db_factory.kw["bind"].sync_engine
    yield StatementCounter(), engine


# ---------------------------------------------------------------------------
# Self-scan run record (scan_pinned)
# ---------------------------------------------------------------------------


def _self_scan_counts(world: World, state: State) -> dict[str, int]:
    world.s.expire_all()
    scan = world.s.get(Scan, state.scan_id)
    assert scan is not None
    return security_check_self_scan._open_finding_counts(world.s, scan)


def test_self_scan_counts_keep_an_automatically_resolved_finding(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = after_cutover(world)
    counts = _self_scan_counts(world, state)
    assert sum(counts.values()) == POST_OPEN[PINNED]
    # The critical is on minimist, which the default branch resolved: the
    # scan that has it still counts it.
    assert counts["critical"] == 1
    pin_mode(monkeypatch, security_check_self_scan, CURRENT)
    counts = _self_scan_counts(world, state)
    assert sum(counts.values()) == POST_OPEN[CURRENT]
    assert counts.get("critical", 0) == 0


def test_self_scan_counts_a_container_scan_by_its_gate(world: World) -> None:
    """A container scan's rows read the ``container`` pair's identity rows:
    their verdicts count, the ``sca`` pair's do not."""
    scan_id = world.scan(ref="main", kind="container")
    state = State(world, scan_id, world.persist(scan_id))
    identities = world.link(state.rows, gate="container")
    sca_scan = world.scan(ref="main")
    sca_identities = world.link(world.persist(sca_scan))
    for fid in sca_identities.values():
        world.set_finding(fid, status="new", verdict_status="false_positive")
    assert sum(_self_scan_counts(world, state).values()) == 34
    for fid in identities.values():
        world.set_finding(fid, status="new", verdict_status="false_positive")
    assert sum(_self_scan_counts(world, state).values()) == 0


def test_self_scan_count_is_one_statement(world: World) -> None:
    from sqlalchemy import event

    state = after_cutover(world)
    world.s.expire_all()
    scan = world.s.get(Scan, state.scan_id)
    assert scan is not None
    seen: list[str] = []

    def record(*args: Any) -> None:
        seen.append(args[2])

    engine = world.s.get_bind()
    event.listen(engine, "before_cursor_execute", record)
    try:
        security_check_self_scan._open_finding_counts(world.s, scan)
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert len(seen) == 1


# ---------------------------------------------------------------------------
# Action queue: gate inputs (scan_pinned), KEV deadlines (current)
# ---------------------------------------------------------------------------


async def _queue(session: AsyncSession, state: State) -> dict[str, Any]:
    today = datetime.now(tz=UTC).date()
    builds = await action_queue_service._blocked_builds(
        session, project_ids=[state.world.project.id]
    )
    (blocked,) = [b for b in builds.projects if b.scan_id == state.scan_id]
    kev = await action_queue_service._kev_sla(session, scan_ids=[state.scan_id], today=today)
    due = await action_queue_service._kev_due_projects(
        session, scan_ids=[state.scan_id], today=today
    )
    return {
        "critical": blocked.critical_cve_count,
        "epss": blocked.epss_gate_count,
        "kev": (kev.overdue, kev.due_soon),
        "due": due.get(state.world.project.id),
    }


def _kev_date(state: State, key: Key) -> date:
    from sqlalchemy import select

    from models import Vulnerability

    found = state.world.s.execute(
        select(Vulnerability.kev_due_date).where(Vulnerability.external_id == key[0])
    ).scalar_one()
    assert isinstance(found, date)
    return found


async def test_action_queue_gate_inputs_keep_an_automatically_resolved_finding(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    state = after_cutover(world)
    assert await _queue(session, state) == {
        # The gate's inputs: minimist's critical and axios's EPSS still count
        # on the scan that has them.
        "critical": 1,
        "epss": 2,
        # Deadlines owed now: axios was resolved, lodash 0 closed by a person.
        "kev": (0, 1),
        "due": _kev_date(state, state.lodash[3]),
    }


@pytest.mark.parametrize("mode", [PINNED, CURRENT])
async def test_action_queue_pinned_to_one_mode_reads_it_everywhere(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """The pin reaches every query of the module (so the parity test above
    compares two real modes): one mode for all four reads."""
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    state = after_cutover(world)
    pin_mode(monkeypatch, action_queue_service, mode)
    pin_mode(monkeypatch, policy_gate, mode)
    got = await _queue(session, state)
    if mode == PINNED:
        assert (got["critical"], got["epss"], got["kev"]) == (1, 2, (1, 1))
    else:
        assert (got["critical"], got["epss"], got["kev"]) == (0, 1, (0, 1))


async def test_action_queue_statements_stay_fixed(
    world: World,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    counter: tuple[StatementCounter, Any],
) -> None:
    monkeypatch.setenv("GATE_EPSS_THRESHOLD", "0.5")
    count, engine = counter
    after = after_cutover(world)
    with count.watching(engine):
        await _queue(session, after)
    # The snapshot and its JIT setting, whose gates read exceptions, the gate's own inputs for any
    # number of projects, the names of the blocked ones, KEV counts, KEV projects.
    # The license exceptions of groups are one of the inputs, and which scans have
    # source match evidence is another.
    assert count.count == 19


# ---------------------------------------------------------------------------
# Metrics (current)
# ---------------------------------------------------------------------------

_OPEN_LINE = re.compile(r'^bomlens_portal_vulnerability_findings_open\{severity="(\w+)"\} (\d+)')


async def _open_metric(session: AsyncSession) -> int:
    body = await metrics_service.render_metrics()
    return sum(int(m.group(2)) for line in body.splitlines() if (m := _OPEN_LINE.match(line)))


async def test_metrics_do_not_count_an_automatically_resolved_finding(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A baseline per mode: other tests leave cut-over pairs behind, which
    # the two modes count differently.
    start_current = await _open_metric(session)
    with monkeypatch.context() as pinned:
        pin_mode(pinned, metrics_service, PINNED)
        start_pinned = await _open_metric(session)
    after_cutover(world)
    assert await _open_metric(session) - start_current == POST_OPEN[CURRENT]
    pin_mode(monkeypatch, metrics_service, PINNED)
    assert await _open_metric(session) - start_pinned == POST_OPEN[PINNED]


async def test_metrics_open_count_is_one_statement_however_many_rows(
    world: World, session: AsyncSession, counter: tuple[StatementCounter, Any]
) -> None:
    count, _ = counter
    # The scrape reads over a connection of its own, so watch every engine.
    with count.watching(Engine):
        await _open_metric(session)
    baseline = count.count
    after_cutover(world)
    after_cutover(World(world.s))
    with count.watching(Engine):
        await _open_metric(session)
    assert count.count == baseline
    reads = [s for s in count.statements if "open_finding_verdicts" in s]
    assert len(reads) == 1


# ---------------------------------------------------------------------------
# ISO/IEC 18974 evidence (current)
# ---------------------------------------------------------------------------


async def _last_analyzed(session: AsyncSession, project_id: uuid.UUID) -> datetime | None:
    from services.coverage_service import coverage_for_projects

    coverage = await coverage_for_projects(session, [project_id])
    facts = await iso18974_evidence_service.load_facts(session, coverage)
    return facts[project_id].last_analyzed_at


async def test_evidence_reads_the_persons_review_date_after_the_cutover(
    world: World, session: AsyncSession
) -> None:
    after_cutover(world)
    # The snapshot still says 2026-11-02; the identity row is the truth.
    assert await _last_analyzed(session, world.project.id) == PERSON_ANALYZED_AT


async def test_evidence_facts_are_two_statements(
    world: World, session: AsyncSession, counter: tuple[StatementCounter, Any]
) -> None:
    from services.coverage_service import coverage_for_projects

    count, engine = counter
    after_cutover(world)
    coverage = await coverage_for_projects(session, [world.project.id])
    with count.watching(engine):
        await iso18974_evidence_service.load_facts(session, coverage)
    assert count.count == 2


# ---------------------------------------------------------------------------
# Dashboard trends (scan_pinned)
# ---------------------------------------------------------------------------


async def _trend(
    session: AsyncSession, world: World, now: datetime
) -> list[tuple[int, int, int, int]]:
    trends = await dashboard_trends_service.get_dashboard_trends(
        session, actor=world.actor, days=7, now=now
    )
    return [
        (p.critical_open, p.kev_open, p.new_findings, p.resolved_findings) for p in trends.points
    ]


def _two_scans(world: World, build: Any, now: datetime) -> tuple[State, State]:
    first = build(world, created_at=now - timedelta(days=4))
    second = build(world, created_at=now - timedelta(days=2))
    return first, second


async def test_trends_do_not_see_the_automatic_resolution(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan 8: a past scan is a fixed snapshot. The default branch resolved
    minimist and axios; the days the scans stood for still carry them."""
    now = datetime.now(tz=UTC)
    _two_scans(world, after_cutover, now)
    points = await _trend(session, world, now)
    assert points[2:] == [(1, 2, 0, 0)] * 5
    pin_mode(monkeypatch, dashboard_trends_service, CURRENT)
    points = await _trend(session, world, now)
    # Read in current mode the resolution would rewrite history: only lodash 3.
    assert points[2:] == [(0, 1, 0, 0)] * 5


async def test_trends_show_a_persons_verdict_on_the_days_before_it(
    world: World, session: AsyncSession
) -> None:
    """D2b-12: on a cut-over pair a person's verdict is one per finding, so
    a verdict given today also lowers the days before it. Documented, and
    asserted so a change to it is a decision rather than an accident."""
    now = datetime.now(tz=UTC)
    first, _ = _two_scans(world, after_cutover, now)
    world.set_finding(first.identities[first.key(CRITICAL)], verdict_status="not_affected")
    points = await _trend(session, world, now)
    assert points[2:] == [(0, 2, 0, 0)] * 5


async def test_trends_statements_do_not_grow_with_the_scans(
    world: World, session: AsyncSession, counter: tuple[StatementCounter, Any]
) -> None:
    count, engine = counter
    now = datetime.now(tz=UTC)
    _two_scans(world, after_cutover, now)
    with count.watching(engine):
        await _trend(session, world, now)
    once = count.count
    _two_scans(world, after_cutover, now)
    with count.watching(engine):
        await _trend(session, world, now)
    # Twice the scans, the same statements.
    assert count.count == once
