# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A person's committed day shows at once (stage 3, unit 3-01, D3-13).

The assignment PATCH of a package finding writes the identity row's
``committed_due_on``; ``refresh_pair`` derives the SLA ``due_on`` from it.
Until 3-01 the refresh ran only in the hourly beat, so the deadline a person
brought forward showed up to an hour late. Now the write refreshes the rows
it changed in the same transaction, under the pair's judgment lock.

A row the SLA gives no deadline (outside the workflow, the secondary
source, paused by an exception) keeps none: the person's day is then read
back as ``manual_due_on``, "a date a person set, not an SLA", and nothing
that counts deadlines reads it (the ``sla`` filters of both lists, the
overdue census, both sweeps).

Every finding comes from the recorded Trivy output saved through the real
ingest and judged by the portal's own judgment (rule 3); the write goes
through ``update_finding_assignment``, the route's service, and every read
is a new session after its commit (rule 6). The clock of the write is pinned
so the ``If-Match`` token's single move per write is an exact value.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

import pytest
import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.security import CurrentUser
from models import FindingException, SecurityFinding, VulnerabilityFinding
from services import sca_verdict
from services.security_finding_read_service import (
    FindingFilters,
    finding_detail,
    list_findings,
)
from services.vulnerability_service import (
    VulnerabilityConflict,
    get_vulnerability_detail,
    list_project_vulnerabilities,
    overdue_counts_by_severity,
    update_finding_assignment,
)
from tasks import security_finding_sla as finding_sweep
from tasks import vuln_sla_sweep as sca_sweep
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration.scan.test_sca_one_sla_db import (
    CRITICAL_ID,
    NPM,
    World,
    load,
    one,
    only,
)

pytestmark = pytest.mark.integration

F = SecurityFinding
VF = VulnerabilityFinding


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks import sca_identity_link as task_mod

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("VULN_SLA_ALERTS_ENABLED", "true")
    for gate in ("SCA", "CONTAINER"):
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            monkeypatch.delenv(f"SECURITY_FINDING_SLA_DAYS_{gate}_{severity}", raising=False)
            monkeypatch.delenv(f"VULN_SLA_DAYS_{severity}", raising=False)
    monkeypatch.setattr(task_mod, "enqueue_link", lambda _scan_id: None)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def factory(db_factory: async_sessionmaker[Any]) -> AsyncIterator[async_sessionmaker[Any]]:
    yield db_factory


STEP = timedelta(microseconds=1)


class _FrozenClock(datetime):
    """``datetime`` with ``now`` pinned to :attr:`at`."""

    at: datetime = datetime.min.replace(tzinfo=UTC)

    @classmethod
    def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
        return cls.at if tz is None else cls.at.astimezone(tz)


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> datetime:
    """Pin the clock the judgment lock hands the write (``locked_pair``): a
    whole second ahead of real time, so the token it writes is later than
    any the scan wrote. Returns the pinned time."""
    at = (datetime.now(tz=UTC) + timedelta(minutes=5)).replace(microsecond=0)
    monkeypatch.setattr(_FrozenClock, "at", at)
    monkeypatch.setattr(sca_verdict, "datetime", _FrozenClock)
    return at


def _today() -> date:
    return datetime.now(tz=UTC).date()


def _actor(world: World) -> CurrentUser:
    return principal_for(world.member, team_ids=[world.team.id])


def _end_of(day: date) -> datetime:
    return datetime.combine(day + timedelta(days=1), time.min, tzinfo=UTC)


def _snapshot(world: World, finding_id: uuid.UUID) -> uuid.UUID:
    """The latest scan row linked to the identity row."""
    vid: uuid.UUID = world.s.execute(
        select(VF.id)
        .where(VF.security_finding_id == finding_id)
        .order_by(VF.created_at.desc(), VF.id.desc())
        .limit(1)
    ).scalar_one()
    world.s.rollback()
    return vid


async def _patch(
    factory: async_sessionmaker[Any],
    world: World,
    vid: uuid.UUID,
    day: date | None,
    *,
    if_match: datetime | None = None,
) -> dict[str, Any]:
    async with factory() as session:
        return await update_finding_assignment(
            session,
            finding_id=vid,
            actor=_actor(world),
            changes={"due_on": day},
            if_match=if_match,
        )


async def _detail(factory: async_sessionmaker[Any], world: World, vid: uuid.UUID) -> Any:
    async with factory() as session:
        return await get_vulnerability_detail(session, finding_id=vid, actor=_actor(world))


async def _list_item(
    factory: async_sessionmaker[Any], world: World, vid: uuid.UUID, **filters: Any
) -> dict[str, Any] | None:
    async with factory() as session:
        items, _total, _dist = await list_project_vulnerabilities(
            session, project_id=world.project.id, actor=_actor(world), limit=500, **filters
        )
    found = {item["id"]: item for item in items}
    return found.get(vid)


async def _finding_item(
    factory: async_sessionmaker[Any], world: World, fid: uuid.UUID, **filters: Any
) -> Any:
    async with factory() as session:
        page = await list_findings(
            session,
            _actor(world),
            world.project.id,
            filters=FindingFilters(include_secondary=True, **filters),
            limit=500,
        )
    found = {item.id: item for item in page.items}
    return found.get(fid)


async def _census(factory: async_sessionmaker[Any]) -> dict[str, int]:
    async with factory() as session:
        return await overdue_counts_by_severity(session)


def _alerted_projects(world: World) -> set[uuid.UUID]:
    """Projects either sweep would alert on for a deadline that crossed in
    the last ten days."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(days=10)
    finding = {
        row[0]
        for row in finding_sweep.crossed_counts(world.s, start=start, now=now, today=now.date())
    }
    sca = set(sca_sweep._breached_counts(world.s, window_start=start, now=now))
    world.s.rollback()
    return finding | sca


def _token(world: World, fid: uuid.UUID) -> datetime:
    token: datetime = world.s.execute(
        select(F.verdict_changed_at).where(F.id == fid)
    ).scalar_one()
    world.s.rollback()
    return token


# ---------------------------------------------------------------------------
# A tracked row: the deadline is there at once
# ---------------------------------------------------------------------------


async def test_a_committed_day_is_the_deadline_at_once(
    world: World, factory: async_sessionmaker[Any], frozen: datetime
) -> None:
    """Set, clear, set again: each write's response and the next read (a new
    session) name the deadline the write gives, with no refresh in between,
    and each write moves the ``If-Match`` token exactly once."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.sla_started_at is not None and row.due_on is not None
    computed = row.due_on
    vid = _snapshot(world, row.id)
    committed = frozen.date() + timedelta(days=2)
    assert committed < computed

    stale = _token(world, row.id)
    set_ = await _patch(factory, world, vid, committed)
    assert set_["sla_due_date"] == set_["effective_due_date"] == _end_of(committed)
    assert (set_["due_on"], set_["due_source"], set_["manual_due_on"]) == (
        committed,
        "manual",
        None,
    )
    # One move: a second bump in the same write would be one step later.
    assert set_["updated_at"] == frozen == _token(world, row.id)
    assert one(world.project.id).due_on == committed

    detail = await _detail(factory, world, vid)
    assert detail["effective_due_date"] == _end_of(committed)
    assert (detail["due_source"], detail["manual_due_on"]) == ("manual", None)
    listed = await _list_item(factory, world, vid)
    assert listed is not None
    assert listed["effective_due_date"] == _end_of(committed)
    assert (listed["due_source"], listed["manual_due_on"]) == ("manual", None)
    item = await _finding_item(factory, world, row.id)
    assert (item.due_on, item.due_source, item.manual_due_on) == (committed, "manual", None)

    # The token read before the write no longer matches.
    with pytest.raises(VulnerabilityConflict):
        await _patch(factory, world, vid, None, if_match=stale)

    cleared = await _patch(factory, world, vid, None, if_match=set_["updated_at"])
    assert cleared["effective_due_date"] == _end_of(computed)
    assert (cleared["due_source"], cleared["manual_due_on"]) == ("sla", None)
    assert cleared["updated_at"] == frozen + STEP == _token(world, row.id)
    assert one(world.project.id).due_on == computed

    again = frozen.date() + timedelta(days=1)
    reset = await _patch(factory, world, vid, again, if_match=cleared["updated_at"])
    assert reset["effective_due_date"] == _end_of(again)
    assert reset["updated_at"] == frozen + 2 * STEP == _token(world, row.id)
    assert one(world.project.id).due_on == again
    detail = await _detail(factory, world, vid)
    assert detail["effective_due_date"] == _end_of(again)


async def test_a_later_committed_day_leaves_the_deadline(
    world: World, factory: async_sessionmaker[Any]
) -> None:
    """The refresh keeps the earlier-of rule: a later day is stored, ignored,
    and not reported as a date without an SLA."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.due_on is not None
    vid = _snapshot(world, row.id)
    later = row.due_on + timedelta(days=30)

    out = await _patch(factory, world, vid, later)
    assert out["effective_due_date"] == _end_of(row.due_on)
    assert (out["due_source"], out["manual_due_ignored"], out["manual_due_on"]) == (
        "sla",
        True,
        None,
    )
    assert one(world.project.id).due_on == row.due_on


# ---------------------------------------------------------------------------
# Rows the SLA gives no deadline
# ---------------------------------------------------------------------------

#: A month before the scans, so the SCA sweep's hand-over (the deadline
#: before the cutover) never keeps a row here.
CUTOVER = datetime.now(tz=UTC) - timedelta(days=30)


def _finalized(world: World) -> uuid.UUID:
    """A row of a pair the contract finalized (2b-17), before its next
    baseline scan: no lifecycle (status NULL) and no SLA start, written
    straight in as the finalization leaves it. The default branch list reads
    the identity deadline, which is NULL."""
    world.run("source", only(load(NPM), CRITICAL_ID), ref="main")
    world.cut_over("sca", CUTOVER)
    row = one(world.project.id)
    world.set_finding(row.id, status=None, sla_started_at=None)
    world.refresh("sca", datetime.now(tz=UTC).date())
    after = one(world.project.id)
    assert (after.status, after.due_on) == (None, None)
    return row.id


def _pull_request_only(world: World) -> uuid.UUID:
    world.cut_over("sca", CUTOVER)
    world.run("source", only(load(NPM), CRITICAL_ID), ref="refs/pull/7/head")
    row = one(world.project.id)
    assert row.status is None
    return row.id


def _secondary(world: World) -> uuid.UUID:
    world.cut_over("sca", CUTOVER)
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    world.set_finding(row.id, observed_by=["sarif"])
    world.refresh("sca", datetime.now(tz=UTC).date())
    assert one(world.project.id).due_on is None
    return row.id


def _exception(world: World, fid: uuid.UUID, last_day: date) -> FindingException:
    exception = FindingException(
        scope_kind="finding",
        project_id=world.project.id,
        check_type="sca",
        security_finding_id=fid,
        justification="Recorded exception that pauses the SLA for this test.",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.admin.id,
        status="approved",
        approved_at=datetime.now(tz=UTC),
        pauses_sla=True,
        expires_on=last_day,
    )
    world.s.add(exception)
    world.s.commit()
    world.set_finding(fid, active_exception_id=exception.id)
    return exception


def _paused(world: World) -> uuid.UUID:
    world.cut_over("sca", CUTOVER)
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    today = datetime.now(tz=UTC).date()
    _exception(world, row.id, today + timedelta(days=20))
    world.refresh("sca", today)
    paused = one(world.project.id)
    assert (paused.due_on, paused.sla_paused_on) == (None, today)
    return row.id


ROWS = {
    "finalized": _finalized,
    "pull_request_only": _pull_request_only,
    "secondary": _secondary,
    "paused": _paused,
}
#: The rows the findings list shows: a finalized pair's rows are the
#: portal's observations there (D2b-10).
ON_FINDINGS_LIST = {"pull_request_only", "secondary", "paused"}
#: The rows the current Vulnerabilities list reads in the current mode: a
#: pull request scan's list is pinned to that scan (2b-12b) and keeps the
#: snapshot rule.
ON_CURRENT_LIST = {"finalized", "secondary", "paused"}


@pytest.mark.parametrize("case", sorted(ROWS))
async def test_a_row_without_an_sla_shows_the_persons_day_and_is_not_counted(
    world: World, factory: async_sessionmaker[Any], case: str
) -> None:
    """A past day, so anything that read it as a deadline would call it
    overdue or alert on it."""
    fid = ROWS[case](world)
    vid = _snapshot(world, fid)
    census = await _census(factory)
    day = datetime.now(tz=UTC).date() - timedelta(days=2)

    out = await _patch(factory, world, vid, day)
    assert (out["due_on"], out["manual_due_on"]) == (day, day)
    assert (out["sla_status"], out["effective_due_date"], out["due_source"]) == (
        None,
        None,
        None,
    )
    assert one(world.project.id).due_on is None
    detail = await _detail(factory, world, vid)
    assert (detail["manual_due_on"], detail["sla_status"]) == (day, None)

    if case in ON_CURRENT_LIST:
        listed = await _list_item(factory, world, vid)
        assert listed is not None
        assert (listed["manual_due_on"], listed["sla_status"]) == (day, None)
        assert await _list_item(factory, world, vid, sla="overdue") is None
    if case in ON_FINDINGS_LIST:
        item = await _finding_item(factory, world, fid)
        assert (item.due_on, item.manual_due_on, item.overdue) == (None, day, False)
        assert await _finding_item(factory, world, fid, sla="overdue") is None
        async with factory() as session:
            found = await finding_detail(session, world.project.id, fid)
        assert (found.due_on, found.manual_due_on) == (None, day)

    assert await _census(factory) == census
    assert world.project.id not in _alerted_projects(world)

    # Cleared, the row has no day at all.
    cleared = await _patch(factory, world, vid, None)
    assert (cleared["due_on"], cleared["manual_due_on"]) == (None, None)


# ---------------------------------------------------------------------------
# A pause: the day shows while it lasts, the deadline once it ends
# ---------------------------------------------------------------------------


async def test_a_committed_day_on_a_paused_row_and_the_end_of_the_pause(
    world: World, factory: async_sessionmaker[Any]
) -> None:
    """While the exception stops the clock the person's day is shown as a
    date without an SLA. A write after the exception's last day closes the
    pause at once, adds the days it took, logs the end as the other refresh
    callers do, and the day is the deadline again."""
    fid = _paused(world)
    vid = _snapshot(world, fid)
    today = datetime.now(tz=UTC).date()
    committed = today + timedelta(days=3)

    out = await _patch(factory, world, vid, committed)
    assert (out["manual_due_on"], out["sla_status"]) == (committed, None)
    item = await _finding_item(factory, world, fid)
    assert (item.sla_paused, item.due_on, item.manual_due_on) == (True, None, committed)

    # The exception ended yesterday, and the recorded pause began five days
    # ago: five days were paused (through the exception's last day).
    row = one(world.project.id)
    assert row.active_exception_id is not None
    world.s.execute(
        update(FindingException)
        .where(FindingException.id == row.active_exception_id)
        .values(
            requested_at=datetime.now(tz=UTC) - timedelta(days=10),
            expires_on=today - timedelta(days=1),
        )
    )
    world.s.commit()
    world.set_finding(
        fid,
        sla_paused_on=today - timedelta(days=5),
        sla_paused_until=today - timedelta(days=1),
    )

    with structlog.testing.capture_logs() as logs:
        resumed = await _patch(factory, world, vid, committed - timedelta(days=1))
    after = one(world.project.id)
    assert (after.sla_paused_on, after.sla_paused_until, after.sla_paused_days) == (None, None, 5)
    assert after.due_on == committed - timedelta(days=1)
    assert resumed["effective_due_date"] == _end_of(committed - timedelta(days=1))
    assert (resumed["due_source"], resumed["manual_due_on"]) == ("manual", None)
    ended = [e for e in logs if e["event"] == "security_finding.sla_pause_ended"]
    assert [(e["finding_id"], e["days_added"], e["cause"]) for e in ended] == [
        (str(fid), 5, "committed_due_change")
    ]


async def test_a_write_without_a_day_refreshes_nothing(
    world: World, factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a write of the committed day refreshes: an assignment alone, or
    the same day again, leaves the SLA columns to the beat."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    vid = _snapshot(world, row.id)
    await _patch(factory, world, vid, _today() + timedelta(days=2))

    from services import security_finding_sla

    calls: list[Any] = []
    real = security_finding_sla.refresh_pair

    def counted(*args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs.get("finding_ids"))
        return real(*args, **kwargs)

    monkeypatch.setattr(security_finding_sla, "refresh_pair", counted)
    async with factory() as session:
        await update_finding_assignment(
            session,
            finding_id=vid,
            actor=_actor(world),
            changes={"ticket_key": "SEC-1"},
        )
    await _patch(factory, world, vid, _today() + timedelta(days=2))
    assert calls == []
    await _patch(factory, world, vid, _today() + timedelta(days=1))
    assert calls == [[row.id]]


async def test_the_refresh_of_one_row_leaves_the_others_of_the_pair(
    world: World, factory: async_sessionmaker[Any]
) -> None:
    """The write refreshes the row it changed, not the pair: another row's
    stale deadline waits for the beat as before."""
    world.cut_over("sca")
    world.run("source", load(NPM))
    rows_by_id = {r.id: r for r in _rows(world)}
    target, other = sorted(rows_by_id)[:2]
    stale = date(2030, 1, 1)
    world.set_finding(other, due_on=stale)
    vid = _snapshot(world, target)
    await _patch(factory, world, vid, _today() + timedelta(days=1))
    after = {r.id: r for r in _rows(world)}
    assert after[target].due_on == _today() + timedelta(days=1)
    assert after[other].due_on == stale


def _rows(world: World) -> list[SecurityFinding]:
    from tests.integration.scan.test_sca_one_sla_db import rows

    return rows(world.project.id)
