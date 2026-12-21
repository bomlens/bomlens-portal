# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the Vulnerabilities tab reads on a cut-over pair (stage 2b, unit 2b-14).

D2b-19: on a cut-over pair the SCA list, the drawer, the CSV and the overdue
census read the identity row's ``due_on``, the day the finding sweep alerts
on, so the screen and the alert never name different days. Each test makes
the old rule (first detection plus the window, the committed day in the
organization's zone) give a different answer from the identity row, so a
read that fell back to it fails:

* an identity deadline ahead while the old rule says overdue reads ``ok``;
* an identity deadline behind while the old rule says ``ok`` reads overdue,
  and the census and ``?sla=overdue`` count it;
* no identity deadline (a pause, a pull-request-only finding) reads none;
* a committed day equal to the deadline is the ``manual`` source.

A past scan (``scan_pinned``) keeps the person's verdict only: no resolution
time, no recurrence count, and the deadline of the snapshot rule. With the
finding workflow off nothing refreshes the identity deadline and the SCA
sweep keeps the pair, so the list keeps the old rule too. A pair not cut over
reads its snapshot. The drawer's ``pinned_status`` is the status the finding's
own scan reads: a person's ``fixed`` is ``new`` on a pull request scan.

The world is :mod:`tests.integration._sca_verdict_world` (captured Trivy
output through the real persist path).
"""

from __future__ import annotations

import csv
import io
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from models import Scan
from services.table_export_service import stream_vulnerabilities_csv
from services.vulnerability_service import (
    get_vulnerability_detail,
    identity_deadline,
    list_project_vulnerabilities,
    overdue_counts_by_severity,
)
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import State, World, after_cutover

pytestmark = pytest.mark.integration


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


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


def _today() -> date:
    return datetime.now(tz=UTC).date()


def _end_of(day: date) -> datetime:
    return datetime.combine(day + timedelta(days=1), datetime.min.time(), tzinfo=UTC)


#: Long before any severity's window, so the old rule says overdue.
LONG_AGO = datetime.now(tz=UTC) - timedelta(days=400)


class Deadlines:
    """Three tracked lodash findings with identity deadlines that disagree
    with the old rule: ``ahead`` (old rule overdue), ``behind`` (old rule
    ok) and ``none`` (no identity deadline, old rule overdue)."""

    def __init__(self, world: World, state: State) -> None:
        self.state = state
        self.ahead, self.behind, self.none = state.lodash[2], state.lodash[3], state.lodash[4]
        today = _today()
        self.ahead_day = today + timedelta(days=20)
        self.behind_day = today - timedelta(days=3)
        world.set_finding(
            state.identities[self.ahead],
            first_detected_at=LONG_AGO,
            due_on=self.ahead_day,
            committed_due_on=self.ahead_day,
        )
        world.set_finding(
            state.identities[self.behind],
            first_detected_at=datetime.now(tz=UTC),
            due_on=self.behind_day,
        )
        world.set_finding(state.identities[self.none], first_detected_at=LONG_AGO, due_on=None)

    def vid(self, key: Any) -> uuid.UUID:
        return self.state.rows[key]


async def _items(
    session: AsyncSession, world: World, **filters: Any
) -> dict[uuid.UUID, dict[str, Any]]:
    items, _total, _dist = await list_project_vulnerabilities(
        session, project_id=world.project.id, actor=world.actor, limit=500, **filters
    )
    return {item["id"]: item for item in items}


async def test_the_current_list_reads_the_identity_deadline(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    d = Deadlines(world, state)
    items = await _items(session, world)

    ahead = items[d.vid(d.ahead)]
    assert ahead["sla_status"] == "ok"
    assert ahead["sla_due_date"] == ahead["effective_due_date"] == _end_of(d.ahead_day)
    # The committed day is the deadline: the person's date governs.
    assert ahead["due_source"] == "manual"
    assert ahead["due_on"] == d.ahead_day

    behind = items[d.vid(d.behind)]
    assert behind["sla_status"] == "overdue"
    assert behind["effective_due_date"] == _end_of(d.behind_day)
    assert behind["due_source"] == "sla"

    none = items[d.vid(d.none)]
    assert (none["sla_status"], none["sla_due_date"], none["due_source"]) == (None, None, None)

    overdue = await _items(session, world, sla="overdue")
    assert d.vid(d.behind) in overdue
    assert d.vid(d.ahead) not in overdue and d.vid(d.none) not in overdue


async def test_the_drawer_and_the_list_name_the_same_deadline(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    d = Deadlines(world, state)
    items = await _items(session, world)
    for key in (d.ahead, d.behind, d.none):
        detail = await get_vulnerability_detail(session, finding_id=d.vid(key), actor=world.actor)
        row = items[d.vid(key)]
        for field in ("sla_status", "sla_due_date", "effective_due_date", "due_source"):
            assert detail[field] == row[field], (key, field)
    ignored = await get_vulnerability_detail(session, finding_id=d.vid(d.ahead), actor=world.actor)
    assert ignored["manual_due_ignored"] is False


async def test_a_committed_day_later_than_the_deadline_is_ignored(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    d = Deadlines(world, state)
    world.set_finding(state.identities[d.behind], committed_due_on=d.behind_day + timedelta(days=9))
    detail = await get_vulnerability_detail(session, finding_id=d.vid(d.behind), actor=world.actor)
    assert detail["manual_due_ignored"] is True
    assert detail["due_source"] == "sla"


async def test_the_overdue_census_counts_the_identity_deadline(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    behind = state.lodash[3]
    severity = (await _items(session, world))[state.rows[behind]]["severity"]
    before = await overdue_counts_by_severity(session)
    # The old rule says this finding is not overdue (first detected now) and
    # says the other two are; only the identity deadlines count.
    Deadlines(world, state)
    after = await overdue_counts_by_severity(session)
    grown = {sev: after.get(sev, 0) - before.get(sev, 0) for sev in after.keys() | before.keys()}
    assert {sev: n for sev, n in grown.items() if n} == {severity: 1}


async def test_the_csv_reads_the_identity_deadline(world: World, session: AsyncSession) -> None:
    state = after_cutover(world)
    d = Deadlines(world, state)
    chunks = [
        chunk
        async for chunk in stream_vulnerabilities_csv(
            session, project_id=world.project.id, actor=world.actor, filters={}
        )
    ]
    rows = list(csv.DictReader(io.StringIO("".join(chunks).lstrip("﻿"))))
    cve_column = next(c for c in rows[0] if "cve" in c.lower())
    due_column = next(c for c in rows[0] if "sla" in c.lower() and "due" in c.lower())
    by_cve = {row[cve_column]: row[due_column] for row in rows}
    assert by_cve[d.ahead[0]].startswith(_end_of(d.ahead_day).date().isoformat())
    assert by_cve[d.behind[0]].startswith(_end_of(d.behind_day).date().isoformat())
    assert by_cve[d.none[0]] == ""


async def test_the_current_list_shows_the_lifecycle_beside_the_persons_verdict(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    auto = state.axios[5]
    world.set_finding(state.identities[auto], verdict_status="exploitable", reopened_count=2)
    items = await _items(session, world)
    row = items[state.rows[auto]]
    assert (row["status"], row["verdict_status"]) == ("fixed", "exploitable")
    assert row["resolved_at"] is not None
    assert row["reopened_count"] == 2
    assert row["verdict_cut_over"] is True
    # Nobody decided: the person's verdict reads new, never null.
    other = items[state.rows[state.axios[6]]]
    assert (other["status"], other["verdict_status"]) == ("fixed", "new")

    detail = await get_vulnerability_detail(
        session, finding_id=state.rows[auto], actor=world.actor
    )
    assert (detail["status"], detail["verdict_status"]) == ("fixed", "exploitable")
    assert detail["resolved_at"] == row["resolved_at"]
    assert detail["reopened_count"] == 2


async def test_a_past_scan_shows_the_persons_verdict_and_the_snapshot_deadline(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    d = Deadlines(world, state)
    auto = state.axios[5]
    world.set_finding(state.identities[auto], verdict_status="exploitable", reopened_count=2)
    pinned = await _items(session, world, snapshot_scan_id=state.scan_id)

    row = pinned[state.rows[auto]]
    assert row["status"] == row["verdict_status"] == "exploitable"
    assert (row["resolved_at"], row["reopened_count"]) == (None, None)
    # The lifecycle deadline is not seen pinned to a scan: the old rule reads
    # the identity row's first detection, long ago, so overdue.
    assert pinned[d.vid(d.ahead)]["sla_status"] == "overdue"
    assert pinned[d.vid(d.none)]["sla_status"] == "overdue"


async def test_with_the_workflow_off_the_list_keeps_the_sca_rule(
    world: World, session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = after_cutover(world)
    d = Deadlines(world, state)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    items = await _items(session, world)
    assert items[d.vid(d.ahead)]["sla_status"] == "overdue"
    assert items[d.vid(d.none)]["sla_status"] == "overdue"
    detail = await get_vulnerability_detail(session, finding_id=d.vid(d.ahead), actor=world.actor)
    assert detail["sla_status"] == "overdue"




async def test_the_drawer_reads_a_pull_request_scan_as_its_gate_does(
    world: World, session: AsyncSession
) -> None:
    state = after_cutover(world)
    key = state.lodash[2]
    world.set_finding(
        state.identities[key],
        status="fixed",
        verdict_status="fixed",
        resolved_at=datetime.now(tz=UTC),
        resolution_context="general",
    )
    pr = world.scan(ref="feature-x")
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == pr)
        .values(scan_metadata={"ref": "refs/heads/feature-x"})
    )
    world.s.commit()
    rows = world.link(world.persist(pr))
    assert rows[key] == state.identities[key]
    vid = world.rows(pr)[key]
    detail = await get_vulnerability_detail(session, finding_id=vid, actor=world.actor)
    # A person's fixed says nothing about a branch that still has the old
    # version: the build gate of this scan reads it open.
    assert (detail["status"], detail["verdict_status"], detail["pinned_status"]) == (
        "fixed",
        "fixed",
        "new",
    )


def test_identity_deadline_boundaries() -> None:
    now = datetime(2026, 12, 17, 12, tzinfo=UTC)
    today = now.date()
    assert identity_deadline(None, today, now=now) == (None, None, None, False)
    # The deadline is the end of its UTC day: due today is not overdue.
    assert identity_deadline(today, None, now=now)[1] == "imminent"
    assert identity_deadline(today - timedelta(days=1), None, now=now)[1] == "overdue"
    assert identity_deadline(today + timedelta(days=30), None, now=now)[1] == "ok"
    assert identity_deadline(today, today, now=now)[2:] == ("manual", False)
    assert identity_deadline(today, today + timedelta(days=1), now=now)[2:] == ("sla", True)


async def test_every_row_reads_the_finding_layer(world: World, session: AsyncSession) -> None:
    """Since migration 0117 (stage 2b-17) there is no other layer: the API's
    ``verdict_cut_over`` is true on every row, an unlinked one included, which
    reads ``new`` because the scan row holds no verdict of its own."""
    state = after_cutover(world)
    items = await _items(session, world)
    assert items and all(item["verdict_cut_over"] is True for item in items.values())
    unlinked = state.rows[state.lodash[1]]
    assert items[unlinked]["status"] == items[unlinked]["verdict_status"] == "new"
    detail = await get_vulnerability_detail(session, finding_id=unlinked, actor=world.actor)
    assert detail["verdict_cut_over"] is True
    # An unlinked row has no finding to ask an exception for; a linked one
    # names its finding, the one the exception request targets.
    assert detail["security_finding_id"] is None
    linked = state.rows[state.axios[6]]
    detail = await get_vulnerability_detail(session, finding_id=linked, actor=world.actor)
    assert detail["security_finding_id"] == state.identities[state.axios[6]]


async def test_detail_names_no_finding_the_findings_api_hides(
    world: World, session: AsyncSession
) -> None:
    """With the uploads as the baseline source, a finding only the portal's
    scan has seen is an observation: the findings API answers 404 for it, so
    the detail must not point an exception request at it (4-22b). One a
    SARIF upload reports too is a finding and stays named."""
    from models import ProjectSecurityCheckSetting

    state = after_cutover(world)
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="sca",
            baseline_source="sarif_upload",
            baseline_source_origin="pinned",
            baseline_source_reason="Test",
            baseline_source_changed_at=datetime.now(tz=UTC),
        )
    )
    world.s.commit()
    row = state.rows[state.axios[6]]
    detail = await get_vulnerability_detail(session, finding_id=row, actor=world.actor)
    assert detail["security_finding_id"] is None
    world.set_finding(state.identities[state.axios[6]], observed_by=["portal", "sarif"])
    session.expire_all()
    detail = await get_vulnerability_detail(session, finding_id=row, actor=world.actor)
    assert detail["security_finding_id"] == state.identities[state.axios[6]]
