# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The finding episode record (stage 5, unit 5-01a) against real Postgres.

Every finding is made by the real ingest task path (``run_ingest``) from the
recorded tool outputs of ``tests/fixtures/sarif`` (hardening rule 3); a
"fixed" run is the recorded document with whole results removed. A person's
change goes through the service the routes call
(``security_finding_write_service.transition_finding``), the seeding and
the retention through their Celery tasks, the group delete through its
service (rule 6). Every assertion reads committed rows on a session of its
own.

The done criteria of unit 5-01a, each a test below:

* resolve, recur, resolve: two rows whose times do not overlap;
* a person's reversal sets ``reversed_at`` and the new episode carries the
  reversed one's ``measured_from`` on;
* a held resolution keeps the run's ``resolved_at`` and is recorded later;
* a finding a person closed leaves the record alone when a scan stops or
  starts showing it again;
* the episode is written in the transaction of the finding write;
* with ``FINDING_HISTORY_ENABLED`` off nothing is written, whatever runs;
* lifecycle sequences (rule 5): switch on mid-life and seed, off and on
  again, archive and restore, group delete, retention.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import Project, SecurityFinding
from models.security_finding_episode import SecurityFindingEpisode
from services import security_finding_write_service as writes
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    principal_for,
)
from tests._security_check_ingest import findings_of, get_run, ingest_run, seed_upload
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

E = SecurityFindingEpisode
T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=20)
SWITCH = "FINDING_HISTORY_ENABLED"
CHECKOV_RULE = "CKV_AWS_145"
REASON = "the input is a constant, the rule cannot apply"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _environment(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")


class Scene:
    def __init__(self, project: Any, team: Any, actor: Any, admin: Any) -> None:
        self.project_id: uuid.UUID = project.id
        self.group_id: uuid.UUID = team.id
        self.actor = actor
        self.admin = admin


@pytest.fixture
async def scene(db_factory: async_sessionmaker[Any]) -> Scene:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        person = await make_user(session)
        await make_membership(session, user=person, team=team, role="group_admin")
        admin = await make_user(session, is_superuser=True)
        await session.commit()
    return Scene(
        project,
        team,
        principal_for(person, team_ids=[team.id], role="group_admin"),
        principal_for(admin, role="super_admin"),
    )


# ---------------------------------------------------------------------------
# Documents, runs and reads
# ---------------------------------------------------------------------------


def _read(name: str) -> bytes:
    return (fx.FIXTURES / name).read_bytes()


CHECKOV = _read(fx.CHECKOV)


def _variant(name: str, *changes: Callable[[dict[str, Any]], None]) -> bytes:
    document = fx.load(name)
    before = json.dumps(document, sort_keys=True)
    for change in changes:
        change(document)
    assert json.dumps(document, sort_keys=True) != before, "the change did not apply"
    return fx.encode(document)


def _without_rule(document: dict[str, Any]) -> None:
    run = document["runs"][0]
    run["results"] = [r for r in run["results"] if r["ruleId"] != CHECKOV_RULE]
    driver = run["tool"]["driver"]
    used = {r["ruleId"] for r in run["results"]}
    driver["rules"] = [rule for rule in driver["rules"] if rule["id"] in used]
    index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
    for result in run["results"]:
        if "ruleIndex" in result:
            result["ruleIndex"] = index[result["ruleId"]]


def _version(value: str) -> Callable[[dict[str, Any]], None]:
    def change(document: dict[str, Any]) -> None:
        document["runs"][0]["tool"]["driver"]["version"] = value

    return change


WITHOUT = _variant(fx.CHECKOV, _without_rule)


def upload(project_id: uuid.UUID, data: bytes, *, hours: float, gate: str = "iac") -> uuid.UUID:
    run_id = seed_upload(
        project_id, data, check_type=gate, reasons=(), received_at=T0 + timedelta(hours=hours)
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


async def aupload(project_id: uuid.UUID, data: bytes, *, hours: float) -> uuid.UUID:
    return await asyncio.to_thread(upload, project_id, data, hours=hours)


def every_row() -> list[dict[str, Any]]:
    """The whole table, by id: a write, a change or a delete anywhere shows."""
    with sync_session_scope() as session:
        rows = list(session.execute(select(E).order_by(E.id)).scalars())
        session.expunge_all()
    return dump(rows)


def episodes(
    *, project_id: uuid.UUID | None = None, finding_id: uuid.UUID | None = None
) -> list[Any]:
    with sync_session_scope() as session:
        query = select(E).order_by(E.finding_id, E.episode_no)
        if project_id is not None:
            query = query.where(E.project_id == project_id)
        if finding_id is not None:
            query = query.where(E.finding_id == finding_id)
        rows = list(session.execute(query).scalars())
        session.expunge_all()
    return rows


def written_since(start: datetime) -> int:
    """Rows written anywhere since ``start``: inserted, or closed, reversed or
    stamped. Rows another test left for the retention to remove do not
    count, so a prune in between does not hide or fake a write."""
    with sync_session_scope() as session:
        return int(
            session.execute(
                select(func.count())
                .select_from(E)
                .where(
                    (E.created_at >= start)
                    | (E.recorded_at >= start)
                    | (E.reversed_at >= start)
                    | (E.project_deleted_at >= start)
                )
            ).scalar_one()
        )


def db_now() -> datetime:
    with sync_session_scope() as session:
        return session.execute(select(func.now())).scalar_one()


def gone_findings(project_id: uuid.UUID) -> list[SecurityFinding]:
    rows = [f for f in findings_of(project_id) if f.rule_id == CHECKOV_RULE]
    assert len(rows) == 3
    return rows


async def transition(
    db_factory: async_sessionmaker[Any], scene: Scene, finding_id: uuid.UUID, target: str
) -> None:
    async with db_factory() as session:
        await writes.transition_finding(
            session,
            scene.actor,
            scene.project_id,
            finding_id,
            target=target,
            justification=REASON,
            expected_status=None,
            revocation_confirmed=False,
        )


def dump(rows: list[Any]) -> list[dict[str, Any]]:
    return [{c.name: getattr(row, c.name) for c in E.__table__.columns} for row in rows]


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


async def test_with_the_switch_off_nothing_is_written(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record never turned on: every writer, the seeding, the retention and
    a group delete run, and the table does not change at all (no row added,
    changed or removed). The same sequence with the switch on writes rows,
    so the nothing is the switch's (rule 7)."""
    from services.admin_team_service import delete_team
    from tasks.finding_episodes import finding_episode_retention_task, finding_episode_seed_task

    finding_episode_retention_task.apply().get()  # what other tests left to prune
    monkeypatch.setenv(SWITCH, "false")
    before = every_row()
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    await aupload(scene.project_id, CHECKOV, hours=2)
    target = gone_findings(scene.project_id)[0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "not_affected")
    await transition(db_factory, scene, target.id, "analyzing")
    assert finding_episode_seed_task.apply().get()["status"] == "skipped"
    assert finding_episode_retention_task.apply().get()["deleted"] == 0
    assert every_row() == before
    assert episodes(project_id=scene.project_id) == []

    monkeypatch.setenv(SWITCH, "true")
    await aupload(scene.project_id, WITHOUT, hours=3)
    assert episodes(project_id=scene.project_id) == []  # opened while off: nothing to close
    assert finding_episode_seed_task.apply().get()["seeded"] > 0
    assert episodes(project_id=scene.project_id) != []

    # Off again: rows recorded while it was on are still marked by a group
    # delete (decision G of the 5-01a review, as 5-02 does).
    monkeypatch.setenv(SWITCH, "false")
    async with db_factory() as session:
        await session.execute(
            update(Project).where(Project.id == scene.project_id).values(archived_at=func.now())
        )
        await session.commit()
    async with db_factory() as session:
        await delete_team(session, actor=scene.admin, team_id=scene.group_id)
    rows = episodes(project_id=scene.project_id)
    assert rows and {r.project_deleted_at is not None for r in rows} == {True}


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


async def test_resolve_recur_resolve_gives_two_rows_that_do_not_overlap(scene: Scene) -> None:
    first = await aupload(scene.project_id, CHECKOV, hours=0)
    fixed = await aupload(scene.project_id, WITHOUT, hours=1)
    back = await aupload(scene.project_id, CHECKOV, hours=2)
    again = await aupload(scene.project_id, WITHOUT, hours=3)

    for finding in gone_findings(scene.project_id):
        one, two = episodes(finding_id=finding.id)
        assert (one.episode_no, one.open_cause, two.episode_no, two.open_cause) == (
            1,
            "first_detected",
            2,
            "recurred",
        )
        assert one.measured_from == get_run(first).received_at == finding.sla_started_at
        assert one.resolved_at == get_run(fixed).received_at
        assert two.opened_at == two.measured_from == get_run(back).received_at
        assert two.resolved_at == get_run(again).received_at
        # The times to remediate do not overlap.
        assert one.measured_from < one.resolved_at <= two.measured_from < two.resolved_at
        for row in (one, two):
            assert (row.close_kind, row.resolution_context) == ("fixed_by_scan", "general")
            assert row.severity_at_close == finding.severity
            assert row.recorded_at is not None and row.reversed_at is None
            assert (row.project_id, row.group_id, row.check_type) == (
                scene.project_id,
                scene.group_id,
                "iac",
            )
            assert row.paused_days == 0
    # The findings that never left have one open episode each.
    still = [f for f in findings_of(scene.project_id) if f.rule_id != CHECKOV_RULE]
    for finding in still:
        [row] = episodes(finding_id=finding.id)
        assert (row.recorded_at, row.close_kind, row.resolved_at) == (None, None, None)


def _paused(project_id: uuid.UUID, days: int) -> None:
    """What the SLA refresh leaves when a pausing exception ends."""
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(
                SecurityFinding.project_id == project_id, SecurityFinding.rule_id == CHECKOV_RULE
            )
            .values(sla_paused_days=days)
        )
        session.commit()


async def test_paused_days_are_counted_within_the_episode(scene: Scene) -> None:
    await aupload(scene.project_id, CHECKOV, hours=0)
    _paused(scene.project_id, 4)
    await aupload(scene.project_id, WITHOUT, hours=1)
    await aupload(scene.project_id, CHECKOV, hours=2)
    _paused(scene.project_id, 6)
    await aupload(scene.project_id, WITHOUT, hours=3)
    for finding in gone_findings(scene.project_id):
        one, two = episodes(finding_id=finding.id)
        assert (one.paused_days_at_open, one.paused_days) == (0, 4)
        assert (two.paused_days_at_open, two.paused_days) == (4, 2)


async def test_a_held_resolution_keeps_the_run_time_and_is_recorded_later(scene: Scene) -> None:
    """A tool version change holds the resolution; the next run of that
    version resolves at the time of the run that opened the hold. Time to
    remediate reads ``resolved_at``, the period ``recorded_at``."""
    await aupload(scene.project_id, CHECKOV, hours=0)
    held = await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=1
    )
    for finding in gone_findings(scene.project_id):
        [row] = episodes(finding_id=finding.id)
        assert row.recorded_at is None  # held: still open
    await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=2
    )
    for finding in gone_findings(scene.project_id):
        [row] = episodes(finding_id=finding.id)
        assert row.resolved_at == get_run(held).received_at
        assert row.resolution_context == "tool_version_changed"
        # Recorded now, weeks after the run time it carries.
        assert row.recorded_at is not None
        assert row.recorded_at - row.resolved_at > timedelta(days=10)


async def test_a_person_closed_finding_that_comes_and_goes_changes_no_episode(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = gone_findings(scene.project_id)[0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "not_affected")
    [closed] = episodes(finding_id=target.id)
    assert closed.close_kind == "closed_by_person"
    assert closed.resolution_context is None
    before = dump(episodes(project_id=scene.project_id))

    await aupload(scene.project_id, WITHOUT, hours=1)  # closed_resolved
    await aupload(scene.project_id, CHECKOV, hours=2)  # closed_reopen
    row = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert (row.status, row.reopened_count) == ("not_affected", 1)
    after = dump(episodes(project_id=scene.project_id))
    mine = [r for r in after if r["finding_id"] == target.id]
    assert mine == [r for r in before if r["finding_id"] == target.id]
    # The two other findings of the rule did move: the scan was judged.
    assert after != before


# ---------------------------------------------------------------------------
# People
# ---------------------------------------------------------------------------


async def test_a_reversal_is_marked_and_the_next_episode_keeps_the_start(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    first = await aupload(scene.project_id, CHECKOV, hours=0)
    target = gone_findings(scene.project_id)[0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    [one] = episodes(finding_id=target.id)
    assert (one.close_kind, one.reversed_at) == ("fixed_by_person", None)

    await transition(db_factory, scene, target.id, "analyzing")
    one, two = episodes(finding_id=target.id)
    assert one.reversed_at is not None
    assert two.open_cause == "reversed_by_person"
    assert two.measured_from == one.measured_from == get_run(first).received_at
    assert two.opened_at == one.reversed_at
    assert two.recorded_at is None

    # The scan resolving it afterwards closes the second one.
    await aupload(scene.project_id, WITHOUT, hours=1)
    one, two = episodes(finding_id=target.id)
    assert two.close_kind == "fixed_by_scan"


async def test_a_person_moving_between_open_statuses_changes_nothing(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = gone_findings(scene.project_id)[0]
    before = dump(episodes(finding_id=target.id))
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "exploitable")
    assert dump(episodes(finding_id=target.id)) == before


async def test_a_bulk_change_records_every_finding(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    await aupload(scene.project_id, CHECKOV, hours=0)
    ids = [f.id for f in gone_findings(scene.project_id)]
    for finding_id in ids:
        await transition(db_factory, scene, finding_id, "analyzing")
    async with db_factory() as session:
        await writes.bulk_transition(
            session,
            scene.actor,
            scene.project_id,
            finding_ids=ids,
            secret=None,
            target="false_positive",
            justification=REASON,
            revocation_confirmed=False,
        )
    for finding_id in ids:
        [row] = episodes(finding_id=finding_id)
        assert row.close_kind == "closed_by_person"


async def test_the_episode_is_written_in_the_finding_write_transaction(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure after the episode write rolls back both: the status write
    and the episode commit or vanish together."""
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = gone_findings(scene.project_id)[0]
    before = dump(episodes(finding_id=target.id))

    from services import finding_episodes

    real = finding_episodes.record_episodes

    def record_then_fail(session: Any, events: Any) -> Any:
        result = real(session, events)
        assert result.closed == 1  # the episode write ran
        raise RuntimeError("after the episode write")

    await transition(db_factory, scene, target.id, "analyzing")
    before = dump(episodes(finding_id=target.id))
    monkeypatch.setattr(writes, "record_episodes", record_then_fail)
    with pytest.raises(RuntimeError, match="after the episode write"):
        await transition(db_factory, scene, target.id, "fixed")
    row = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert row.status == "analyzing"
    assert dump(episodes(finding_id=target.id)) == before


# ---------------------------------------------------------------------------
# Lifecycle sequences (rule 5)
# ---------------------------------------------------------------------------


def _seed() -> dict[str, Any]:
    from tasks.finding_episodes import finding_episode_seed_task

    result: dict[str, Any] = finding_episode_seed_task.apply().get()
    return result


async def test_switch_on_mid_life_seeds_the_open_findings_once(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "false")
    first = await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    await aupload(scene.project_id, CHECKOV, hours=2)  # the rule's three came back
    await aupload(scene.project_id, WITHOUT, hours=3)  # and went again: resolved
    monkeypatch.setenv(SWITCH, "true")

    _seed()
    rows = episodes(project_id=scene.project_id)
    open_now = [f for f in findings_of(scene.project_id) if f.status == "new"]
    assert {r.finding_id for r in rows} == {f.id for f in open_now}
    assert len(open_now) == 18
    for row in rows:
        assert (row.open_cause, row.episode_no, row.recorded_at) == ("seeded", 1, None)
        assert row.measured_from == get_run(first).received_at
    # A second run seeds nothing.
    assert _seed()["seeded"] == 0
    assert dump(episodes(project_id=scene.project_id)) == dump(rows)


async def test_a_seeded_finding_that_came_back_before_has_no_start(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    await aupload(scene.project_id, CHECKOV, hours=2)
    monkeypatch.setenv(SWITCH, "true")
    _seed()
    for finding in gone_findings(scene.project_id):
        assert finding.reopened_count == 1
        [row] = episodes(finding_id=finding.id)
        assert (row.open_cause, row.measured_from) == ("seeded", None)
    # Closed by the next scan like any other.
    await aupload(scene.project_id, WITHOUT, hours=3)
    for finding in gone_findings(scene.project_id):
        [row] = episodes(finding_id=finding.id)
        assert row.close_kind == "fixed_by_scan"


async def test_off_and_on_again_numbers_on_and_seeds_what_opened_while_off(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)  # episode 1 closed
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=2)  # reopened while off
    monkeypatch.setenv(SWITCH, "true")
    _seed()
    for finding in gone_findings(scene.project_id):
        one, two = episodes(finding_id=finding.id)
        assert one.recorded_at is not None
        assert (two.episode_no, two.open_cause, two.measured_from) == (2, "seeded", None)


async def test_archive_and_restore_seeds_on_restore(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=0)
    with sync_session_scope() as session:
        session.execute(
            update(Project).where(Project.id == scene.project_id).values(archived_at=func.now())
        )
        session.commit()
    monkeypatch.setenv(SWITCH, "true")
    _seed()
    assert episodes(project_id=scene.project_id) == []  # archived: left alone
    with sync_session_scope() as session:
        session.execute(
            update(Project).where(Project.id == scene.project_id).values(archived_at=None)
        )
        session.commit()
    _seed()
    assert len(episodes(project_id=scene.project_id)) == 21


async def test_a_group_delete_keeps_the_rows_and_stamps_them(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    from services.admin_team_service import delete_team

    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    before = episodes(project_id=scene.project_id)
    assert len(before) == 21 and all(r.project_deleted_at is None for r in before)
    async with db_factory() as session:
        await session.execute(
            update(Project).where(Project.id == scene.project_id).values(archived_at=func.now())
        )
        await session.commit()
    async with db_factory() as session:
        await delete_team(session, actor=scene.admin, team_id=scene.group_id)
    after = episodes(project_id=scene.project_id)
    assert [r.id for r in after] == [r.id for r in before]
    assert {r.project_deleted_at is not None for r in after} == {True}
    assert findings_of(scene.project_id) == []
    # Nothing else of the row moved.
    for old, new in zip(dump(before), dump(after), strict=True):
        new = dict(new, project_deleted_at=None)
        assert new == old


async def test_retention_removes_old_closed_rows_and_keeps_open_ones(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks.finding_episodes import finding_episode_retention_task

    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    rows = episodes(project_id=scene.project_id)
    closed = [r for r in rows if r.recorded_at is not None]
    still_open = [r for r in rows if r.recorded_at is None]
    assert len(closed) == 3 and len(still_open) == 18
    young_closed, young_closed_deleted = closed[0], closed[1]
    old_deleted_open, live_open = still_open[0], still_open[1]
    long_ago = datetime.now(tz=UTC) - timedelta(days=1096)
    # A closed row cannot be aged (the trigger keeps it as recorded): an old
    # one is written as such.
    old_closed = _insert_closed(project_id=scene.project_id, recorded_at=long_ago)
    with sync_session_scope() as session:
        session.execute(
            update(E).where(E.id == old_deleted_open.id).values(project_deleted_at=long_ago)
        )
        session.execute(update(E).where(E.id == live_open.id).values(opened_at=long_ago))
        # A closed row is aged by its close, whenever its project went.
        session.execute(
            update(E).where(E.id == young_closed_deleted.id).values(project_deleted_at=long_ago)
        )
        session.commit()
    monkeypatch.setenv("FINDING_HISTORY_RETENTION_DAYS", "100")  # below 400: the default
    result = finding_episode_retention_task.apply().get()
    assert result["retention_days"] == 1095
    left = {r.id for r in episodes(project_id=scene.project_id)}
    assert old_closed not in left and old_deleted_open.id not in left
    assert {young_closed.id, live_open.id, young_closed_deleted.id} <= left
    assert len(left) == 20
    # The switch does not stop the prune (decision G of the 5-01a review).
    monkeypatch.setenv(SWITCH, "false")
    older = _insert_closed(project_id=scene.project_id, recorded_at=long_ago)
    assert finding_episode_retention_task.apply().get()["deleted"] >= 1
    assert older not in {r.id for r in episodes(project_id=scene.project_id)}


# ---------------------------------------------------------------------------
# The table's own guards, each on its own (rule 8)
# ---------------------------------------------------------------------------


def _insert(**values: Any) -> uuid.UUID:
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    row: dict[str, Any] = {
        "finding_id": uuid.uuid4(),
        "project_id": uuid.uuid4(),
        "group_id": uuid.uuid4(),
        "check_type": "sast",
        "episode_no": 1,
        "opened_at": T0,
        "open_cause": "first_detected",
        "measured_from": T0,
    }
    row.update(values)
    with sync_session_scope() as session:
        inserted = session.execute(pg_insert(E).values(**row).returning(E.id)).scalar_one()
        session.commit()
    return inserted


def _insert_closed(**values: Any) -> uuid.UUID:
    """A closed episode of a finding that does not exist."""
    at = values.pop("recorded_at", T0)
    row: dict[str, Any] = {
        "opened_at": at - timedelta(days=3),
        "measured_from": at - timedelta(days=3),
        "resolved_at": at,
        "recorded_at": at,
        "close_kind": "fixed_by_scan",
        "resolution_context": "general",
        "severity_at_close": "high",
        "paused_days": 0,
    }
    row.update(values)
    return _insert(**row)


def test_a_second_open_episode_of_a_finding_is_refused() -> None:
    from sqlalchemy.exc import IntegrityError

    finding_id = uuid.uuid4()
    _insert(finding_id=finding_id)
    with pytest.raises(IntegrityError, match="uq_security_finding_episodes_open_finding"):
        _insert(finding_id=finding_id, episode_no=2)


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"recorded_at": T0}, "closed_together"),
        ({"resolution_context": "general"}, "closed_together"),
        ({"reversed_at": T0}, "reversed_after_close"),
        ({"measured_from": None}, "measured_from"),
        ({"open_cause": "guessed"}, "open_cause"),
        ({"episode_no": 0}, "episode_no"),
    ],
)
def test_the_checks_refuse_a_half_written_row(values: dict[str, Any], constraint: str) -> None:
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError, match=f"ck_security_finding_episodes_{constraint}"):
        _insert(**values)


async def test_a_finding_with_an_open_episode_is_no_seeding_candidate(scene: Scene) -> None:
    """The candidates' own filter, apart from the unique index behind it."""
    from services.finding_episodes import _seed_candidates

    await aupload(scene.project_id, CHECKOV, hours=0)
    with sync_session_scope() as session:
        found = set(
            session.execute(
                _seed_candidates().where(SecurityFinding.project_id == scene.project_id)
            ).scalars()
        )
    assert found == set()


# ---------------------------------------------------------------------------
# The 5-01a review: reversals by a scan, races, off and on again
# ---------------------------------------------------------------------------


def upload_at(project_id: uuid.UUID, data: bytes, received_at: datetime) -> uuid.UUID:
    run_id = seed_upload(project_id, data, check_type="iac", reasons=(), received_at=received_at)
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


async def _persons_fixed(
    db_factory: async_sessionmaker[Any], scene: Scene, finding_id: uuid.UUID
) -> None:
    await transition(db_factory, scene, finding_id, "analyzing")
    await transition(db_factory, scene, finding_id, "fixed")


async def test_a_scan_still_showing_a_persons_fixed_reverses_it(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    """Decision A: a person's ``fixed`` the baseline still shows was not a
    fix. The scan's reopening marks it reversed, and the time runs on from
    where it started."""
    first = await aupload(scene.project_id, CHECKOV, hours=0)
    target = gone_findings(scene.project_id)[0]
    await _persons_fixed(db_factory, scene, target.id)
    [one] = episodes(finding_id=target.id)
    assert one.close_kind == "fixed_by_person"

    later = db_now() + timedelta(minutes=1)
    await asyncio.to_thread(upload_at, scene.project_id, CHECKOV, later)
    row = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert (row.status, row.reopened_count) == ("new", 1)
    one, two = episodes(finding_id=target.id)
    assert one.reversed_at == two.opened_at == later
    assert (two.open_cause, two.recorded_at) == ("reversed_by_person", None)
    assert two.measured_from == one.measured_from == get_run(first).received_at
    # A scan's own fix that comes back is a recurrence, not a reversal.
    other = gone_findings(scene.project_id)[1]
    await asyncio.to_thread(upload_at, scene.project_id, WITHOUT, later + timedelta(minutes=1))
    back = await asyncio.to_thread(
        upload_at, scene.project_id, CHECKOV, later + timedelta(minutes=2)
    )
    a, b = episodes(finding_id=other.id)
    assert (a.close_kind, a.reversed_at, b.open_cause) == ("fixed_by_scan", None, "recurred")
    assert b.measured_from == get_run(back).received_at


async def test_a_run_received_before_a_persons_fixed_opens_after_it(
    scene: Scene, db_factory: async_sessionmaker[Any]
) -> None:
    """Item E of the review: the run was received, a person set ``fixed``,
    then the run was judged. The reopening does not start before the fix it
    takes back, so the two episodes do not overlap."""
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = gone_findings(scene.project_id)[0]
    received = seed_upload(
        scene.project_id,
        CHECKOV,
        check_type="iac",
        reasons=(),
        received_at=T0 + timedelta(hours=1),
    )
    await _persons_fixed(db_factory, scene, target.id)
    assert (await asyncio.to_thread(ingest_run, received))["status"] == "completed"
    one, two = episodes(finding_id=target.id)
    assert get_run(received).received_at < one.resolved_at
    assert two.opened_at == one.resolved_at == one.reversed_at
    assert two.opened_at >= one.resolved_at


async def test_a_fix_while_off_is_closed_unrecorded_when_it_comes_back(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decision C, inline: open, switch off, the scan fixes it, switch on, it
    recurs. The episode the record kept open closes ``closed_unrecorded`` and
    the recurrence opens a new one, so the fixed time is not counted."""
    await aupload(scene.project_id, CHECKOV, hours=0)
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, WITHOUT, hours=1)
    monkeypatch.setenv(SWITCH, "true")
    back = await aupload(scene.project_id, CHECKOV, hours=2)
    for finding in gone_findings(scene.project_id):
        one, two = episodes(finding_id=finding.id)
        assert (one.close_kind, one.resolved_at) == ("closed_unrecorded", get_run(back).received_at)
        assert one.severity_at_close == finding.severity and one.paused_days == 0
        assert (two.episode_no, two.open_cause) == (2, "recurred")
        assert two.opened_at == two.measured_from == get_run(back).received_at


async def test_the_seeding_closes_what_closed_or_went_while_off(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decision C, the beat: the seeding closes an open episode whose finding
    is no longer open, or no longer exists, at the time it runs; a later
    recurrence opens a new episode."""
    from sqlalchemy import delete

    await aupload(scene.project_id, CHECKOV, hours=0)
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, WITHOUT, hours=1)
    still = [f for f in findings_of(scene.project_id) if f.rule_id != CHECKOV_RULE]
    gone_row = still[0]
    with sync_session_scope() as session:
        session.execute(delete(SecurityFinding).where(SecurityFinding.id == gone_row.id))
        session.commit()
    monkeypatch.setenv(SWITCH, "true")
    before = db_now()
    result = _seed()
    assert result["unrecorded"] >= 4
    for finding in gone_findings(scene.project_id):
        [one] = episodes(finding_id=finding.id)
        assert one.close_kind == "closed_unrecorded" and one.resolved_at >= before
    [lost] = episodes(finding_id=gone_row.id)
    assert (lost.close_kind, lost.severity_at_close) == ("closed_unrecorded", None)
    # Still open findings keep their episode.
    [kept] = episodes(finding_id=still[1].id)
    assert kept.recorded_at is None
    await aupload(scene.project_id, CHECKOV, hours=2)
    for finding in gone_findings(scene.project_id):
        one, two = episodes(finding_id=finding.id)
        assert two.open_cause == "recurred" and two.opened_at >= one.resolved_at


async def test_a_persons_fixed_reverted_while_off_is_a_reversal_at_the_seeding(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decision D: the finding has an episode, so the seeding does not start
    it again from its original start. Its fixed was taken back while the
    record was off: a reversal, as rule A."""
    first = await aupload(scene.project_id, CHECKOV, hours=0)
    target, other = gone_findings(scene.project_id)[:2]
    await _persons_fixed(db_factory, scene, target.id)
    await aupload(scene.project_id, WITHOUT, hours=1)  # the other two: fixed by the scan
    monkeypatch.setenv(SWITCH, "false")
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, other.id, "analyzing")
    monkeypatch.setenv(SWITCH, "true")
    _seed()
    one, two = episodes(finding_id=target.id)
    assert one.reversed_at is not None and one.reversed_at == two.opened_at
    assert (two.episode_no, two.open_cause) == (2, "reversed_by_person")
    assert two.measured_from == one.measured_from == get_run(first).received_at
    # A scan's fix taken back while off: the start is unknown.
    a, b = episodes(finding_id=other.id)
    assert (a.close_kind, a.reversed_at) == ("fixed_by_scan", None)
    assert (b.open_cause, b.measured_from) == ("seeded", None)


async def test_a_project_archived_after_the_candidates_were_read_is_left_alone(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item F: the seeding read the candidates, then the project was
    archived (and could be deleted next). The project is rechecked under its
    lock, so nothing is inserted that the group delete would not mark."""
    from services import finding_episodes as fe

    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=0)
    monkeypatch.setenv(SWITCH, "true")
    real = fe._load_after
    archived: list[bool] = []

    def archive_then_load(session: Any, ids: Any) -> Any:
        if not archived:
            with sync_session_scope() as other:
                other.execute(
                    update(Project)
                    .where(Project.id == scene.project_id)
                    .values(archived_at=func.now())
                )
                other.commit()
            archived.append(True)
        return real(session, ids)

    monkeypatch.setattr(fe, "_load_after", archive_then_load)
    _seed()
    assert archived == [True]
    assert episodes(project_id=scene.project_id) == []


def test_the_counts_check_never_hides_a_candidate() -> None:
    """Item J: the seeding skips the anti-join only when the counts say every
    open finding it could hold has its episode; then there is no candidate."""
    from services.finding_episodes import _nothing_to_seed, _seed_candidates

    _seed()
    with sync_session_scope() as session:
        if _nothing_to_seed(session):
            assert session.execute(_seed_candidates().limit(1)).first() is None


async def test_nothing_to_do_skips_the_candidates(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import finding_episodes as fe

    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=0)
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setattr(fe, "_nothing_to_seed", lambda _session: True)

    def refused() -> Any:
        raise AssertionError("the candidates were read")

    monkeypatch.setattr(fe, "_seed_candidates", refused)
    assert _seed()["nothing_to_do"] is True
    assert episodes(project_id=scene.project_id) == []


# ---------------------------------------------------------------------------
# A closed row is kept as recorded (item H)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("resolved_at", T0 - timedelta(days=1)),
        ("measured_from", T0 - timedelta(days=9)),
        ("close_kind", "closed_by_person"),
        ("recorded_at", T0 + timedelta(days=1)),
        ("opened_at", T0 - timedelta(days=8)),
        ("severity_at_close", "low"),
        ("group_id", uuid.uuid4()),
    ],
)
def test_a_closed_row_is_not_changed(column: str, value: Any) -> None:
    from sqlalchemy.exc import IntegrityError

    episode_id = _insert_closed()
    with (
        pytest.raises(IntegrityError, match="a closed finding episode is not changed"),
        sync_session_scope() as session,
    ):
        session.execute(update(E).where(E.id == episode_id).values({column: value}))
        session.commit()


def test_a_closed_row_takes_each_mark_once_and_may_go() -> None:
    from sqlalchemy import delete
    from sqlalchemy.exc import IntegrityError

    episode_id = _insert_closed()
    with sync_session_scope() as session:
        session.execute(update(E).where(E.id == episode_id).values(reversed_at=func.now()))
        session.execute(update(E).where(E.id == episode_id).values(project_deleted_at=func.now()))
        session.commit()
    for column, message in (
        ("reversed_at", "reversed once"),
        ("project_deleted_at", "marked deleted once"),
    ):
        with (
            pytest.raises(IntegrityError, match=message),
            sync_session_scope() as session,
        ):
            session.execute(
                update(E).where(E.id == episode_id).values({column: T0 + timedelta(days=2)})
            )
            session.commit()
    with sync_session_scope() as session:
        assert session.execute(delete(E).where(E.id == episode_id).returning(E.id)).all()
        session.commit()


def test_an_open_row_may_still_close() -> None:
    episode_id = _insert()
    with sync_session_scope() as session:
        session.execute(
            update(E)
            .where(E.id == episode_id)
            .values(
                resolved_at=T0 + timedelta(days=1),
                recorded_at=func.now(),
                close_kind="fixed_by_scan",
                severity_at_close="high",
                paused_days=0,
            )
        )
        session.commit()


def test_the_trigger_function_pins_its_search_path() -> None:
    """With ``pg_temp`` last, a temporary object cannot stand in for a name
    the function uses."""
    from sqlalchemy import text

    with sync_session_scope() as session:
        config = session.execute(
            text(
                "SELECT proconfig FROM pg_proc "
                "WHERE proname = 'security_finding_episodes_closed_immutable'"
            )
        ).scalar_one()
    assert config == ["search_path=pg_catalog, public, pg_temp"]
