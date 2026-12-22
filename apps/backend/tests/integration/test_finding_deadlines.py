# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The deadline outcome record (stage 5, unit 5-01b) against real Postgres.

Findings come from the real ingest path with the recorded tool outputs
(hardening rule 3), a person's change from the service the routes call, the
hourly judging from the SLA refresh task (rule 6). Where time has to pass,
the judging service is called with a later ``today`` (its parameter), never
by rewriting a row. Every assertion reads committed rows.

The done criteria of unit 5-01b, each a test below:

* SLA days, a severity or an approved exception changed later leave past
  rows as they are;
* ``UPDATE`` is refused;
* two runs of the judging give one row per episode;
* a false ``fixed`` taken back cannot avoid ``missed``;
* lifecycle sequences (rule 5): open, miss, reverse, reopen; archive,
  restore (the baseline source sequence is in
  ``test_security_check_baseline_source.py``).
"""

# ruff: noqa: F811 - the fixtures imported from the episode tests
from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import func, insert, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import FindingException, Project, SecurityFinding
from models.security_finding_deadline_outcome import SecurityFindingDeadlineOutcome
from models.security_finding_episode import SecurityFindingEpisode
from services import finding_deadlines as fd
from tests._helpers import make_project
from tests._security_check_ingest import findings_of
from tests.integration.test_finding_episodes import (  # noqa: F401 - fixtures
    CHECKOV,
    SWITCH,
    T0,
    WITHOUT,
    Scene,
    _environment,
    _migrate_once,
    _variant,
    _version,
    _without_rule,
    aupload,
    episodes,
    gone_findings,
    scene,
    transition,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

O = SecurityFindingDeadlineOutcome  # noqa: E741
E = SecurityFindingEpisode
START = T0.date()


def window(monkeypatch: pytest.MonkeyPatch, days: int) -> None:
    """The iac windows of every severity that has one."""
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        monkeypatch.setenv(f"SECURITY_FINDING_SLA_DAYS_IAC_{severity}", str(days))


def today() -> date:
    return datetime.now(tz=UTC).date()


def refresh_and_judge() -> dict[str, Any]:
    """The hourly task: the deadline refresh, then the judging."""
    from tasks.security_finding_sla import security_finding_sla_refresh_task

    result: dict[str, Any] = security_finding_sla_refresh_task.apply().get()
    return result


def judge_on(day: date) -> fd.JudgeSummary:
    with sync_session_scope() as session:
        return fd.judge_deadlines(session, today=day)


def rows(project_id: uuid.UUID | None = None) -> list[tuple[Any, uuid.UUID, int]]:
    """``(row, finding id, episode number)``; a row compares by its values."""
    with sync_session_scope() as session:
        query = select(O, E.finding_id, E.episode_no).join(E, E.id == O.episode_id)
        if project_id is not None:
            query = query.where(O.project_id == project_id)
        found = session.execute(query.order_by(E.finding_id, E.episode_no)).all()
        out = [
            (
                SimpleNamespace(**{c.name: getattr(r[0], c.name) for c in O.__table__.columns}),
                r[1],
                r[2],
            )
            for r in found
        ]
    return out


def every_row() -> list[dict[str, Any]]:
    with sync_session_scope() as session:
        found = list(session.execute(select(O).order_by(O.id)).scalars())
        session.expunge_all()
    return [{c.name: getattr(r, c.name) for c in O.__table__.columns} for r in found]


def by_finding(project_id: uuid.UUID) -> dict[uuid.UUID, list[Any]]:
    out: dict[uuid.UUID, list[Any]] = {}
    for outcome, finding_id, number in rows(project_id):
        out.setdefault(finding_id, []).append((number, outcome))
    return out


def with_deadline(project_id: uuid.UUID) -> list[SecurityFinding]:
    return [f for f in findings_of(project_id) if f.due_on is not None]


def without_deadline(project_id: uuid.UUID) -> list[SecurityFinding]:
    return [f for f in findings_of(project_id) if f.due_on is None]


def _set_archived(project_id: uuid.UUID, archived: bool) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(Project)
            .where(Project.id == project_id)
            .values(archived_at=func.now() if archived else None)
        )
        session.commit()


async def _pausing_exception(
    db_factory: async_sessionmaker[Any], scene: Scene, finding_id: uuid.UUID
) -> None:
    """An approved exception that pauses the clock, recorded through the
    approval's own apply step."""
    from services.finding_exception_service import apply_approval

    async with db_factory() as session:
        exception = FindingException(
            scope_kind="finding",
            project_id=scene.project_id,
            check_type="iac",
            security_finding_id=finding_id,
            justification="the resource is replaced next quarter by a managed one",
            decision_kind="accept",
            requested_by_user_id=scene.actor.id,
            approver_user_id=scene.admin.id,
            status="approved",
            approved_at=datetime.now(tz=UTC),
            pauses_sla=True,
            expires_on=today() + timedelta(days=30),
        )
        session.add(exception)
        await session.flush()
        await apply_approval(session, exception, actor_id=scene.admin.id)
        await session.commit()


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


async def test_with_the_switch_off_no_outcome_is_written(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Closes before and after the deadline and the hourly judging, with the
    record off: the table does not change. The same sequence on writes rows
    (rule 7)."""
    window(monkeypatch, 5)
    monkeypatch.setenv(SWITCH, "false")
    before = every_row()
    await aupload(scene.project_id, CHECKOV, hours=0)
    assert "deadline_outcomes" not in refresh_and_judge()  # the task asks the switch
    with sync_session_scope() as session:
        assert fd.judge_deadlines(session, today=today()).as_dict()["missed"] == 0
    await aupload(scene.project_id, WITHOUT, hours=24 * 10)
    target = findings_of(scene.project_id)[0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "not_affected")
    assert every_row() == before

    monkeypatch.setenv(SWITCH, "true")
    async with db_factory() as session:
        from models import Team

        team = await session.get(Team, scene.group_id)
        other = await make_project(session, team=team)
        await session.commit()
    await aupload(other.id, CHECKOV, hours=0)
    refresh_and_judge()
    assert rows(other.id) != []
    assert rows(scene.project_id) == []


# ---------------------------------------------------------------------------
# At a close
# ---------------------------------------------------------------------------


async def test_a_fix_by_the_deadline_is_met(scene: Scene, monkeypatch: pytest.MonkeyPatch) -> None:
    window(monkeypatch, 60)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    gone = gone_findings(scene.project_id)
    found = by_finding(scene.project_id)
    assert set(found) == {f.id for f in gone if f.due_on is not None}
    assert found, "the fixture must give the rule a severity with a window"
    for finding in gone:
        if finding.due_on is None:
            continue
        [(number, row)] = found[finding.id]
        assert number == 1
        assert (row.outcome, row.due_on, row.overdue_at_start) == (
            "met",
            START + timedelta(days=60),
            False,
        )
        assert row.due_on == finding.due_on
        assert (row.project_id, row.group_id, row.check_type, row.severity) == (
            scene.project_id,
            scene.group_id,
            "iac",
            finding.severity,
        )
        assert row.decided_on == today()
    # Written in the transaction of the close: the same now().
    with sync_session_scope() as session:
        pairs = session.execute(
            select(O.created_at, E.recorded_at)
            .join(E, E.id == O.episode_id)
            .where(O.project_id == scene.project_id)
        ).all()
    assert pairs and all(created == recorded for created, recorded in pairs)


async def test_a_close_after_the_deadline_is_missed_whether_or_not_it_was_judged(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No hourly run in between: the close itself decides ``missed``, for a
    scan's fix and for a person's other close alike."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    still = [f for f in with_deadline(scene.project_id) if f.rule_id != "CKV_AWS_145"][0]
    await transition(db_factory, scene, still.id, "analyzing")
    await transition(db_factory, scene, still.id, "not_affected")
    await aupload(scene.project_id, WITHOUT, hours=24 * 10)
    found = by_finding(scene.project_id)
    gone = [f for f in gone_findings(scene.project_id) if f.due_on is not None]
    assert gone
    for finding in [*gone, still]:
        [(_, row)] = found[finding.id]
        assert (row.outcome, row.due_on) == ("missed", START + timedelta(days=5))
    assert set(found) == {f.id for f in [*gone, still]}


async def test_a_person_close_by_the_deadline_is_closed_by_person_not_met(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """D5-8: closing is never counted as meeting the deadline."""
    window(monkeypatch, 60)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "not_affected")
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on) == ("closed_by_person", target.due_on)
    with sync_session_scope() as session:
        counted = session.execute(
            select(func.count()).select_from(O).where(O.id == row.id, fd.counted_in_ratio())
        ).scalar_one()
    assert counted == 0


async def test_a_close_while_paused_is_paused_without_a_deadline(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    window(monkeypatch, 60)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    await _pausing_exception(db_factory, scene, target.id)
    paused = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert (paused.due_on, paused.sla_paused_on) == (None, today())
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on, row.overdue_at_start) == ("paused", None, False)


async def test_a_finding_without_a_deadline_gets_no_row(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    # ``info`` has no window on any gate: the next refresh clears its deadline.
    lowered = gone_findings(scene.project_id)[0]
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding).where(SecurityFinding.id == lowered.id).values(severity="info")
        )
        session.commit()
    refresh_and_judge()
    none = without_deadline(scene.project_id)
    assert [f.id for f in none] == [lowered.id]
    await aupload(scene.project_id, WITHOUT, hours=24 * 10)
    found = by_finding(scene.project_id)
    assert {f.id for f in none} & set(found) == set()
    assert found  # the others were judged


# ---------------------------------------------------------------------------
# The hourly judging
# ---------------------------------------------------------------------------


async def test_the_judging_writes_missed_once_and_later_changes_leave_the_rows(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan acceptance: two runs give one row per episode, and the SLA days,
    a severity and an approved exception changed afterwards move nothing."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    due = with_deadline(scene.project_id)
    first = refresh_and_judge()["deadline_outcomes"]
    assert first["missed"] >= len(due)
    found = by_finding(scene.project_id)
    assert set(found) == {f.id for f in due}
    for finding in due:
        [(_, row)] = found[finding.id]
        assert (row.outcome, row.due_on, row.overdue_at_start, row.decided_on) == (
            "missed",
            START + timedelta(days=5),
            False,
            today(),
        )
    mine = rows(scene.project_id)
    snapshot = every_row()

    second = refresh_and_judge()["deadline_outcomes"]
    assert second["missed"] == 0
    assert every_row() == snapshot

    window(monkeypatch, 90)
    refresh_and_judge()
    assert {f.due_on for f in with_deadline(scene.project_id)} == {START + timedelta(days=90)}
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == due[0].id)
            .values(severity="info" if due[0].severity != "info" else "low")
        )
        session.commit()
    refresh_and_judge()
    await _pausing_exception(db_factory, scene, due[1].id)
    refresh_and_judge()
    await aupload(scene.project_id, WITHOUT, hours=1)  # the rule's findings fixed early
    assert rows(scene.project_id) == mine
    assert every_row() == snapshot


async def test_a_resolution_held_past_the_deadline_is_judged_at_its_release(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every target held: not judged while the deadline passes. The release
    resolves at the held run's time, before the deadline: ``met``."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    held_document = _variant(fx.CHECKOV, _without_rule, _version("3.4.12"))
    await aupload(scene.project_id, held_document, hours=1)
    gone = [f for f in gone_findings(scene.project_id) if f.due_on is not None]
    assert gone
    refresh_and_judge()
    found = by_finding(scene.project_id)
    assert {f.id for f in gone} & set(found) == set()
    assert found  # the findings not held were judged
    await aupload(scene.project_id, held_document, hours=24 * 10)  # releases the hold
    found = by_finding(scene.project_id)
    for finding in gone:
        [(_, row)] = found[finding.id]
        assert (row.outcome, row.due_on) == ("met", START + timedelta(days=5))


async def test_a_held_finding_is_judged_once_a_target_is_not_held(scene: Scene) -> None:
    """The held condition reads the targets: one target back to present and
    the finding is judged again (a dismissed hold)."""
    from models import SecurityFindingTarget

    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=1
    )
    gone = [f for f in gone_findings(scene.project_id) if f.due_on is not None]
    late = max(f.due_on for f in gone if f.due_on is not None) + timedelta(days=1)
    judge_on(late)
    assert {f.id for f in gone} & set(by_finding(scene.project_id)) == set()
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFindingTarget)
            .where(SecurityFindingTarget.finding_id == gone[0].id)
            .values(state="present", hold_reason=None, hold_id=None)
        )
        session.commit()
    judge_on(late)
    found = by_finding(scene.project_id)
    assert gone[0].id in found
    assert {f.id for f in gone[1:]} & set(found) == set()


async def test_a_recurrence_after_the_deadline_is_overdue_at_start(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)  # met
    await aupload(scene.project_id, CHECKOV, hours=24 * 10)  # back after the deadline
    summary = refresh_and_judge()["deadline_outcomes"]
    gone = [f for f in gone_findings(scene.project_id) if f.due_on is not None]
    assert summary["overdue_at_start"] >= len(gone)
    found = by_finding(scene.project_id)
    for finding in gone:
        (n1, one), (n2, two) = found[finding.id]
        assert (n1, one.outcome, one.overdue_at_start) == (1, "met", False)
        assert (n2, two.outcome, two.overdue_at_start) == (2, "missed", True)
    with sync_session_scope() as session:
        counted = set(
            session.execute(
                select(O.id).where(O.project_id == scene.project_id, fd.counted_in_ratio())
            ).scalars()
        )
    assert {two.id for f in gone for (_, two) in found[f.id][1:]} & counted == set()


async def test_a_seeded_episode_past_its_deadline_is_overdue_at_start(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks.finding_episodes import finding_episode_seed_task

    window(monkeypatch, 5)
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=0)
    monkeypatch.setenv(SWITCH, "true")
    finding_episode_seed_task.apply().get()
    refresh_and_judge()
    found = by_finding(scene.project_id)
    assert set(found) == {f.id for f in with_deadline(scene.project_id)}
    assert {(row.outcome, row.overdue_at_start) for v in found.values() for _, row in v} == {
        ("missed", True)
    }


async def test_a_project_archived_after_the_candidates_were_read_is_not_judged(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project is rechecked under its share lock: an archive committed
    after the candidates were read leaves them unjudged."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    real = fd._lock
    archived: list[bool] = []

    def archive_then_lock(session: Any, candidates: Any) -> Any:
        if not archived and any(r.project_id == scene.project_id for r in candidates):
            _set_archived(scene.project_id, True)
            archived.append(True)
        return real(session, candidates)

    monkeypatch.setattr(fd, "_lock", archive_then_lock)
    judge_on(today())
    assert archived == [True]
    assert rows(scene.project_id) == []


# ---------------------------------------------------------------------------
# Reversal chains
# ---------------------------------------------------------------------------


async def test_open_miss_reverse_reopen_keeps_the_one_missed_row(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rule 5: the earlier ``missed`` stands, the later episodes of the chain
    write nothing, closed or open."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    refresh_and_judge()
    [(number, missed)] = by_finding(scene.project_id)[target.id]
    assert (number, missed.outcome) == (1, "missed")
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")  # a person's fixed
    await transition(db_factory, scene, target.id, "analyzing")  # taken back
    one, two = episodes(finding_id=target.id)
    assert (one.reversed_at is not None, two.open_cause) == (True, "reversed_by_person")
    refresh_and_judge()
    judge_on(today() + timedelta(days=400))
    await aupload(scene.project_id, WITHOUT, hours=24 * 19)  # the scan fixes it
    assert episodes(finding_id=target.id)[1].recorded_at is not None
    assert by_finding(scene.project_id)[target.id] == [(1, missed)]
    # The reversed episode's ``missed`` still counts (only a later decision
    # of the chain would replace it, and there is none).
    with sync_session_scope() as session:
        counted = session.execute(
            select(func.count()).select_from(O).where(O.id == missed.id, fd.counted_in_ratio())
        ).scalar_one()
    assert counted == 1


async def test_a_false_fixed_taken_back_cannot_avoid_missed(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan acceptance. The person's ``fixed`` was in time (``met``); once it
    is taken back, the reopened episode is judged on that first deadline,
    not on a later one, and readers leave the ``met`` out."""
    window(monkeypatch, 30)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    first_due = START + timedelta(days=30)
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    [(number, met)] = by_finding(scene.project_id)[target.id]
    assert (number, met.outcome, met.due_on) == (1, "met", first_due)
    await transition(db_factory, scene, target.id, "analyzing")  # taken back

    # A longer window later: the chain keeps its first deadline.
    window(monkeypatch, 365)
    refresh_and_judge()
    assert next(f for f in findings_of(scene.project_id) if f.id == target.id).due_on == (
        START + timedelta(days=365)
    )
    judge_on(first_due)  # the last day itself is in time
    assert by_finding(scene.project_id)[target.id] == [(1, met)]
    judge_on(first_due + timedelta(days=1))
    (_, kept), (number, missed) = by_finding(scene.project_id)[target.id]
    assert (kept, number) == (met, 2)
    assert (missed.outcome, missed.due_on, missed.overdue_at_start) == (
        "missed",
        first_due,
        False,
    )
    with sync_session_scope() as session:
        both = O.id.in_([met.id, missed.id])
        counted = set(session.execute(select(O.id).where(both, fd.counted_in_ratio())).scalars())
        superseded = set(session.execute(select(O.id).where(both, fd.superseded())).scalars())
    assert (counted, superseded) == ({missed.id}, {met.id})


# ---------------------------------------------------------------------------
# Archive and restore (rule 5)
# ---------------------------------------------------------------------------


async def test_archive_and_restore_judges_on_the_restore_day(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    _set_archived(scene.project_id, True)
    refresh_and_judge()
    judge_on(today() + timedelta(days=3))
    assert rows(scene.project_id) == []  # archived: not judged
    _set_archived(scene.project_id, False)
    refresh_and_judge()
    found = by_finding(scene.project_id)
    assert set(found) == {f.id for f in with_deadline(scene.project_id)}
    assert {(row.outcome, row.decided_on) for v in found.values() for _, row in v} == {
        ("missed", today())
    }


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------


async def _one_row(scene: Scene, monkeypatch: pytest.MonkeyPatch) -> Any:
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    refresh_and_judge()
    return rows(scene.project_id)[0][0]


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("outcome", "met"),
        ("due_on", date(2030, 1, 1)),
        ("decided_on", date(2030, 1, 1)),
        ("overdue_at_start", True),
        ("severity", "low"),
        ("group_id", uuid.uuid4()),
    ],
)
async def test_an_update_is_refused(
    scene: Scene, monkeypatch: pytest.MonkeyPatch, column: str, value: Any
) -> None:
    row = await _one_row(scene, monkeypatch)
    with sync_session_scope() as session:
        with pytest.raises(DBAPIError, match="a finding deadline outcome is not changed"):
            session.execute(update(O).where(O.id == row.id).values({column: value}))
        session.rollback()
    with sync_session_scope() as session:
        # Even an update that changes nothing.
        with pytest.raises(DBAPIError, match="a finding deadline outcome is not changed"):
            session.execute(text("UPDATE security_finding_deadline_outcomes SET id = id"))
        session.rollback()
    assert rows(scene.project_id)[0][0].outcome == row.outcome


async def test_the_trigger_pins_its_search_path(scene: Scene) -> None:
    with sync_session_scope() as session:
        config = session.execute(
            text(
                "SELECT proconfig FROM pg_proc "
                "WHERE proname = 'security_finding_deadline_outcomes_immutable'"
            )
        ).scalar_one()
    assert config == ["search_path=pg_catalog, public, pg_temp"]


async def test_one_row_per_episode_and_the_counts_come_from_the_insert(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = await _one_row(scene, monkeypatch)
    again = {
        "episode_id": row.episode_id,
        "project_id": row.project_id,
        "group_id": row.group_id,
        "check_type": row.check_type,
        "severity": row.severity,
        "due_on": row.due_on,
        "outcome": "missed",
        "overdue_at_start": False,
        "decided_on": today(),
    }
    with sync_session_scope() as session:
        assert fd._insert(session, [again]) == fd.Tally(0, 0, 0)
        session.commit()
    with sync_session_scope() as session:
        with pytest.raises(IntegrityError, match="uq_security_finding_deadline_outcomes_episode"):
            session.execute(insert(O).values(again))
        session.rollback()


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"outcome": "paused", "due_on": date(2026, 1, 1)}, "due_on"),
        ({"outcome": "met", "due_on": None}, "due_on"),
        ({"outcome": "met", "overdue_at_start": True}, "overdue_at_start"),
        ({"outcome": "late"}, "outcome"),
    ],
)
async def test_the_constraints_refuse_rows_no_writer_makes(
    scene: Scene, monkeypatch: pytest.MonkeyPatch, values: dict[str, Any], constraint: str
) -> None:
    await aupload(scene.project_id, CHECKOV, hours=0)
    [episode, *_] = episodes(project_id=scene.project_id)
    base = {
        "episode_id": episode.id,
        "project_id": scene.project_id,
        "group_id": scene.group_id,
        "check_type": "iac",
        "severity": "high",
        "due_on": date(2026, 1, 1),
        "outcome": "missed",
        "overdue_at_start": False,
        "decided_on": today(),
    }
    with sync_session_scope() as session:
        with pytest.raises(
            IntegrityError, match=f"ck_security_finding_deadline_outcomes_{constraint}"
        ):
            session.execute(insert(O).values({**base, **values}))
        session.rollback()


def _episode(scene: Scene, *, closed_days_ago: int | None) -> uuid.UUID:
    """An episode written directly, open or closed that long ago (the
    trigger guards updates only)."""
    opened = datetime.now(tz=UTC) - timedelta(days=1300)
    values: dict[str, Any] = {
        "finding_id": uuid.uuid4(),
        "project_id": scene.project_id,
        "group_id": scene.group_id,
        "check_type": "iac",
        "episode_no": 1,
        "opened_at": opened,
        "open_cause": "first_detected",
        "measured_from": opened,
    }
    if closed_days_ago is not None:
        closed = datetime.now(tz=UTC) - timedelta(days=closed_days_ago)
        values.update(
            resolved_at=closed,
            recorded_at=closed,
            close_kind="fixed_by_scan",
            paused_days=0,
            severity_at_close="high",
        )
    with sync_session_scope() as session:
        found = session.execute(insert(E).values(values).returning(E.id)).scalar_one()
        session.commit()
    return uuid.UUID(str(found))


def _outcome(scene: Scene, episode_id: uuid.UUID, decided_on: date) -> None:
    with sync_session_scope() as session:
        session.execute(
            insert(O).values(
                episode_id=episode_id,
                project_id=scene.project_id,
                group_id=scene.group_id,
                check_type="iac",
                severity="high",
                due_on=date(2023, 1, 1),
                outcome="missed",
                decided_on=decided_on,
            )
        )
        session.commit()


async def test_retention_removes_old_rows_and_an_old_episode_takes_its_row(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """By ``decided_on`` past ``FINDING_HISTORY_RETENTION_DAYS``; and an
    episode the episode retention removes takes its row with it."""
    from tasks.finding_episodes import finding_episode_retention_task

    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    refresh_and_judge()
    judged = {row.episode_id for row, _, _ in rows(scene.project_id)}
    assert judged
    # An old row on an episode that stays (open, live project).
    kept_episode = _episode(scene, closed_days_ago=None)
    _outcome(scene, kept_episode, today() - timedelta(days=1096))
    # A row one day younger than the retention stays.
    edge_episode = _episode(scene, closed_days_ago=None)
    _outcome(scene, edge_episode, today() - timedelta(days=1095))
    # A young row on an episode closed long ago: it goes with the episode.
    gone_episode = _episode(scene, closed_days_ago=1200)
    _outcome(scene, gone_episode, today())

    result = finding_episode_retention_task.apply().get()
    assert result["outcomes_deleted"] >= 1 and result["deleted"] >= 1
    left = {row.episode_id for row, _, _ in rows(scene.project_id)}
    assert left == judged | {edge_episode}
    assert {e.id for e in episodes(project_id=scene.project_id)} >= {kept_episode, edge_episode}
    assert gone_episode not in {e.id for e in episodes(project_id=scene.project_id)}


async def test_a_reopening_after_an_unrecorded_close_is_judged_on_its_own(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off and on again (rule 5): a close made while the record was off is
    ``closed_unrecorded`` and is not a reversal, so a person reopening the
    finding starts no chain with the earlier ``missed``; the new episode is
    judged by itself."""
    from tasks.finding_episodes import finding_episode_seed_task

    window(monkeypatch, 5)
    monkeypatch.setenv(SWITCH, "false")
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    await aupload(scene.project_id, CHECKOV, hours=2)  # came back: start unknown
    monkeypatch.setenv(SWITCH, "true")
    finding_episode_seed_task.apply().get()
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    refresh_and_judge()
    [(_, first)] = by_finding(scene.project_id)[target.id]
    assert (first.outcome, first.overdue_at_start) == ("missed", True)

    monkeypatch.setenv(SWITCH, "false")
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")  # not recorded
    monkeypatch.setenv(SWITCH, "true")
    finding_episode_seed_task.apply().get()  # closes it closed_unrecorded
    await transition(db_factory, scene, target.id, "analyzing")
    one, two = episodes(finding_id=target.id)
    assert (one.close_kind, one.reversed_at, one.measured_from) == ("closed_unrecorded", None, None)
    assert (two.open_cause, two.measured_from) == ("reversed_by_person", None)
    refresh_and_judge()
    (_, kept), (number, second) = by_finding(scene.project_id)[target.id]
    assert (kept, number) == (first, 2)
    assert (second.outcome, second.overdue_at_start) == ("missed", False)


async def test_a_finding_held_in_one_target_and_shown_in_another_is_judged(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a finding every target of which is held waits: shown by a second
    scan target, it is open there and its deadline passed."""
    import asyncio

    from tests._security_check_ingest import ingest_run, seed_upload

    def upload_to(data: bytes, hours: float, target: str) -> None:
        run_id = seed_upload(
            scene.project_id,
            data,
            check_type="iac",
            received_at=T0 + timedelta(hours=hours),
            scan_target=target,
        )
        assert ingest_run(run_id)["status"] == "completed"

    window(monkeypatch, 5)
    await asyncio.to_thread(upload_to, CHECKOV, 0, "")
    await asyncio.to_thread(upload_to, CHECKOV, 0.5, "second")
    held = _variant(fx.CHECKOV, _without_rule, _version("3.4.12"))
    await asyncio.to_thread(upload_to, held, 1, "")
    gone = [f for f in gone_findings(scene.project_id) if f.due_on is not None]
    assert gone
    from models import SecurityFindingTarget

    with sync_session_scope() as session:
        states = {
            (r.finding_id, r.state)
            for r in session.execute(
                select(SecurityFindingTarget).where(
                    SecurityFindingTarget.finding_id.in_([f.id for f in gone])
                )
            ).scalars()
        }
    assert states == {(f.id, s) for f in gone for s in ("held", "present")}
    refresh_and_judge()
    found = by_finding(scene.project_id)
    for finding in gone:
        [(_, row)] = found[finding.id]
        assert row.outcome == "missed"


async def test_an_exception_the_refresh_has_not_seen_yet_stops_the_judging(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The judging reads the exception in force, not only the deadline the
    refresh left: a pausing exception recorded on the finding with its
    deadline still set (no refresh ran since) keeps the episode unjudged."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    async with db_factory() as session:
        exception = FindingException(
            scope_kind="finding",
            project_id=scene.project_id,
            check_type="iac",
            security_finding_id=target.id,
            justification="the resource is replaced next quarter by a managed one",
            decision_kind="accept",
            requested_by_user_id=scene.actor.id,
            approver_user_id=scene.admin.id,
            status="approved",
            approved_at=datetime.now(tz=UTC),
            pauses_sla=True,
            expires_on=today() + timedelta(days=30),
        )
        session.add(exception)
        await session.commit()
        exception_id = exception.id
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == target.id)
            .values(active_exception_id=exception_id)
        )
        session.commit()
    assert next(f for f in findings_of(scene.project_id) if f.id == target.id).due_on is not None
    judge_on(today())
    found = by_finding(scene.project_id)
    assert target.id not in found
    assert found  # the others were judged
