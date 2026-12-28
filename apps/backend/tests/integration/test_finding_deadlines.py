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
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import FindingException, Project, SecurityFinding, Team
from models.security_finding_deadline_outcome import SecurityFindingDeadlineOutcome
from models.security_finding_episode import SecurityFindingEpisode
from services import finding_deadlines as fd
from tests._db_required import no_app_role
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
    # A window long enough that no deadline has passed when it is cleared
    # (a deadline that passed is decided before it moves).
    window(monkeypatch, 5000)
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


_START = object()


def _episode(
    scene: Scene,
    *,
    closed_days_ago: int | None,
    finding_id: uuid.UUID | None = None,
    episode_no: int = 1,
    cause: str = "first_detected",
    measured_from: Any = _START,
    close_kind: str = "fixed_by_scan",
    **extra: Any,
) -> uuid.UUID:
    """An episode written directly, open or closed that long ago (the
    trigger guards updates only)."""
    opened = datetime.now(tz=UTC) - timedelta(days=1300 - episode_no)
    values: dict[str, Any] = {
        "finding_id": finding_id or uuid.uuid4(),
        "project_id": scene.project_id,
        "group_id": scene.group_id,
        "check_type": "iac",
        "episode_no": episode_no,
        "opened_at": opened,
        "open_cause": cause,
        "measured_from": opened if measured_from is _START else measured_from,
    }
    if closed_days_ago is not None:
        closed = datetime.now(tz=UTC) - timedelta(days=closed_days_ago)
        values.update(
            resolved_at=closed,
            recorded_at=closed,
            close_kind=close_kind,
            paused_days=0,
            severity_at_close="high",
        )
    values.update(extra)
    with sync_session_scope() as session:
        found = session.execute(insert(E).values(values).returning(E.id)).scalar_one()
        session.commit()
    return uuid.UUID(str(found))


def _outcome(
    scene: Scene,
    episode_id: uuid.UUID,
    decided_on: date,
    outcome: str = "missed",
    due_on: date = date(2023, 1, 1),
) -> uuid.UUID:
    with sync_session_scope() as session:
        found = session.execute(
            insert(O)
            .values(
                episode_id=episode_id,
                project_id=scene.project_id,
                group_id=scene.group_id,
                check_type="iac",
                severity="high",
                due_on=due_on,
                outcome=outcome,
                decided_on=decided_on,
            )
            .returning(O.id)
        ).scalar_one()
        session.commit()
    return uuid.UUID(str(found))


async def test_retention_removes_a_row_only_with_its_episode(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H1: no row leaves by its own age; an episode the retention
    removes takes its row (the cascade), and the app role cannot delete a
    row by itself."""
    from tasks.finding_episodes import finding_episode_retention_task

    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    refresh_and_judge()
    judged = {row.episode_id for row, _, _ in rows(scene.project_id)}
    assert judged
    # An old row on an episode that stays (open, live project): it stays.
    kept_episode = _episode(scene, closed_days_ago=None)
    _outcome(scene, kept_episode, today() - timedelta(days=1096))
    # A young row on an episode closed long ago: it goes with the episode.
    gone_episode = _episode(scene, closed_days_ago=1200)
    _outcome(scene, gone_episode, today())

    result = finding_episode_retention_task.apply().get()
    assert result["deleted"] >= 1 and "outcomes_deleted" not in result
    left = {row.episode_id for row, _, _ in rows(scene.project_id)}
    assert left == judged | {kept_episode}
    assert kept_episode in {e.id for e in episodes(project_id=scene.project_id)}
    assert gone_episode not in {e.id for e in episodes(project_id=scene.project_id)}

    with sync_session_scope() as session:
        granted = session.execute(
            text(
                "SELECT has_table_privilege('trustedoss_app', "
                "'security_finding_episodes', 'DELETE') "
                "FROM pg_roles WHERE rolname = 'trustedoss_app'"
            )
        ).scalar()
    if not granted:
        no_app_role("no trustedoss_app grants in this database (single-role mode)")
    with sync_session_scope() as session:
        session.execute(text("SET LOCAL ROLE trustedoss_app"))
        with pytest.raises(DBAPIError, match="permission denied"):
            session.execute(delete(O).where(O.episode_id == kept_episode))
        session.rollback()
    with sync_session_scope() as session:
        session.execute(text("SET LOCAL ROLE trustedoss_app"))
        session.execute(delete(E).where(E.id == kept_episode))  # the cascade runs
        session.commit()
    assert kept_episode not in {row.episode_id for row, _, _ in rows(scene.project_id)}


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


def _record_pause_without_refresh(scene: Scene, finding_id: uuid.UUID) -> None:
    """A pausing exception set on the finding as an approval records it,
    with no refresh after it: the finding keeps its deadline and no
    ``sla_paused_on`` (the refresh lag the judging must not depend on)."""
    with sync_session_scope() as session:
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
        session.flush()
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == finding_id)
            .values(active_exception_id=exception.id)
        )
        session.commit()


async def test_a_pause_the_refresh_has_not_seen_after_the_deadline_does_not_shield(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review M1: a pause that starts after the deadline does not take it
    back, whether or not a refresh recorded it yet."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    _record_pause_without_refresh(scene, target.id)
    finding = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert (finding.due_on, finding.sla_paused_on) == (START + timedelta(days=5), None)
    judge_on(today())
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on) == ("missed", START + timedelta(days=5))


async def test_a_pause_in_time_the_refresh_has_not_seen_pauses_the_close(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review M1 (Codex), L1: the close reads the pause by the judging's own
    rule (the exception in force), not by whether a refresh recorded it."""
    window(monkeypatch, 5000)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    _record_pause_without_refresh(scene, target.id)
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on) == ("paused", None)


@pytest.mark.parametrize("change", ["exception", "sla_days", "severity"])
async def test_a_deadline_that_passed_is_decided_before_it_moves(
    scene: Scene,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    """Review M1 (coordinator principle): a change after the deadline (an
    exception approved, more SLA days, another severity) clears or moves the
    deadline only after the outcome on the deadline in force is written, in
    the same transaction, whatever ran before."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    passed = START + timedelta(days=5)
    assert target.due_on == passed < today()
    assert by_finding(scene.project_id) == {}  # nothing judged yet
    if change == "exception":
        await _pausing_exception(db_factory, scene, target.id)
    else:
        if change == "sla_days":
            window(monkeypatch, 900)
        else:
            with sync_session_scope() as session:
                session.execute(
                    update(SecurityFinding)
                    .where(SecurityFinding.id == target.id)
                    .values(severity="info")
                )
                session.commit()
        from services.security_finding_sla import refresh_all

        assert refresh_all(today=today()).failed == 0  # the refresh alone
    moved = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert moved.due_on is None or moved.due_on > today()
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on, row.decided_on) == ("missed", passed, today())


async def test_only_the_deadlines_a_refresh_moves_are_decided_before_it(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not one that stays, not a row outside ``finding_ids``, and not one of
    another gate, whose window is not the one the refresh works with."""
    from services.security_finding_sla import refresh_pair

    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    mine = {f.id for f in with_deadline(scene.project_id)}
    assert len(mine) > 1
    passed = START + timedelta(days=5)
    with sync_session_scope() as session:
        other = SecurityFinding(
            project_id=scene.project_id,
            check_type="sast",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="semgrep",
            rule_id="r1",
            location_uri="src/a.py",
            fingerprint_basis="line",
            severity="high",
            status="new",
            first_seen_at=T0,
            last_seen_at=T0,
            first_seen_baseline_at=T0,
            last_seen_baseline_at=T0,
            first_detected_at=T0,
            sla_started_at=T0,
            due_on=passed,
        )
        session.add(other)
        session.commit()
        other_id = other.id
    decided: list[set[uuid.UUID]] = []
    judge = fd.judge_before_move

    def spy(session: Any, finding_ids: Any, **kwargs: Any) -> Any:
        decided.append(set(finding_ids))
        return judge(session, finding_ids, **kwargs)

    monkeypatch.setattr(fd, "judge_before_move", spy)

    def refresh(**kwargs: Any) -> set[uuid.UUID]:
        decided.clear()
        with sync_session_scope() as session:
            refresh_pair(session, scene.project_id, "iac", today=today(), **kwargs)
            session.commit()
        return set().union(*decided)

    assert passed < today()
    assert refresh() == set()
    window(monkeypatch, 900)
    first = min(mine, key=str)
    assert refresh(finding_ids=[first]) == {first}
    assert set(by_finding(scene.project_id)) == {first}
    assert refresh() == mine - {first}
    assert other_id not in by_finding(scene.project_id)


@pytest.mark.parametrize("left", ["busy", "failed"])
async def test_the_hourly_task_leaves_out_only_the_pairs_it_did_not_refresh(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, left: str
) -> None:
    """Review H4 and re-check D: a pair the pass left busy or failed may have
    stale deadlines, so its findings are not judged; every other pair is.
    The next pass that refreshes the pair judges it."""
    import tasks.security_finding_sla as task_module
    from services.security_finding_sla import RefreshSummary

    window(monkeypatch, 5)
    async with db_factory() as session:
        team = await session.get(Team, scene.group_id)
        other = await make_project(session, team=team)
        await session.commit()
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(other.id, CHECKOV, hours=0)
    real = task_module.refresh_all  # type: ignore[attr-defined]

    def stale_pair(**kw: Any) -> RefreshSummary:
        real(**kw)
        return RefreshSummary(pairs=1, left=[(scene.project_id, "iac")], **{left: 1})

    monkeypatch.setattr(task_module, "refresh_all", stale_pair)
    from tasks.security_finding_sla import security_finding_sla_refresh_task

    result = security_finding_sla_refresh_task.apply()
    if left == "failed":
        assert isinstance(result.result, RuntimeError)
    else:
        assert result.get()["deadline_outcomes"]["pairs_left_out"] == 1
    assert by_finding(scene.project_id) == {}
    assert {row.outcome for row, _, _ in rows(other.id)} == {"missed"}
    monkeypatch.setattr(task_module, "refresh_all", real)
    assert refresh_and_judge()["deadline_outcomes"]["pairs_left_out"] == 0
    assert by_finding(scene.project_id)


async def test_a_finding_held_in_one_target_and_absent_in_the_other_waits(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H2: no target shows it (one holds a resolution, the other no
    longer reports it), so whether it is fixed is not known yet."""
    import asyncio

    from models import SecurityFindingTarget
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
    await asyncio.to_thread(
        upload_to, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), 1, ""
    )
    await asyncio.to_thread(upload_to, WITHOUT, 1.5, "second")
    gone = [f for f in gone_findings(scene.project_id) if f.due_on is not None]
    assert gone
    with sync_session_scope() as session:
        states = {
            (r.finding_id, r.state)
            for r in session.execute(
                select(SecurityFindingTarget).where(
                    SecurityFindingTarget.finding_id.in_([f.id for f in gone])
                )
            ).scalars()
        }
    assert states == {(f.id, s) for f in gone for s in ("held", "absent")}
    late = max(f.due_on for f in gone if f.due_on is not None) + timedelta(days=1)
    judge_on(late)
    assert {f.id for f in gone} & set(by_finding(scene.project_id)) == set()


async def test_a_chain_deadline_judges_a_finding_that_has_none_now(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review L2: a false fixed taken back, then the finding loses its
    deadline (another severity); the chain keeps the first one."""
    window(monkeypatch, 30)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    first_due = START + timedelta(days=30)
    assert first_due >= today()
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    await transition(db_factory, scene, target.id, "analyzing")  # taken back
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding).where(SecurityFinding.id == target.id).values(severity="info")
        )
        session.commit()
    refresh_and_judge()
    assert next(f for f in findings_of(scene.project_id) if f.id == target.id).due_on is None
    judge_on(first_due + timedelta(days=1))
    (_, met), (number, missed) = by_finding(scene.project_id)[target.id]
    assert (met.outcome, number, missed.outcome, missed.due_on) == (
        "met",
        2,
        "missed",
        first_due,
    )


async def test_a_person_reopening_a_scan_fix_continues_its_chain(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review L3: the scan's fix was ``met``; a person reopens it (it carries
    the start on), so the reopened episode is judged on the first deadline
    and readers leave the ``met`` out."""
    window(monkeypatch, 30)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)  # the scan's fix, in time
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    first_due = START + timedelta(days=30)
    [(_, met)] = by_finding(scene.project_id)[target.id]
    assert met.outcome == "met"
    await transition(db_factory, scene, target.id, "analyzing")  # a person reopens
    one, two = episodes(finding_id=target.id)
    assert (one.close_kind, one.reversed_at) == ("fixed_by_scan", None)
    assert (two.open_cause, two.measured_from) == ("reversed_by_person", one.measured_from)
    judge_on(first_due + timedelta(days=1))
    (_, kept), (number, missed) = by_finding(scene.project_id)[target.id]
    assert (kept, number, missed.outcome, missed.due_on) == (met, 2, "missed", first_due)
    with sync_session_scope() as session:
        both = O.id.in_([met.id, missed.id])
        counted = set(session.execute(select(O.id).where(both, fd.counted_in_ratio())).scalars())
        superseded = set(session.execute(select(O.id).where(both, fd.superseded())).scalars())
    assert (counted, superseded) == ({missed.id}, {met.id})


async def test_a_reversal_whose_chain_deadline_is_ahead_is_not_a_candidate(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review Info: the hourly candidates hold only chains past their
    deadline; one still ahead is not read (nor counted as not written)."""
    window(monkeypatch, 30)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    await transition(db_factory, scene, target.id, "analyzing")  # taken back
    with sync_session_scope() as session:
        found = session.execute(fd._candidates(today()).where(E.finding_id == target.id)).all()
    assert found == []
    judge_on(today())
    assert [n for n, _ in by_finding(scene.project_id)[target.id]] == [1]  # the met only
    with sync_session_scope() as session:
        last_day = session.execute(
            fd._candidates(START + timedelta(days=30)).where(E.finding_id == target.id)
        ).all()
    assert last_day == []  # the last day itself is in time
    with sync_session_scope() as session:
        found = session.execute(
            fd._candidates(START + timedelta(days=31)).where(E.finding_id == target.id)
        ).all()
    assert len(found) == 1


async def test_retention_keeps_a_chain_while_an_episode_of_it_stays(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H1: the chain's ``missed`` is not removed while its reopened
    episode is open (it would be judged again without it); once the whole
    chain is past the retention it goes, outcome and all."""
    import tasks.finding_episodes as task_module

    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    refresh_and_judge()
    [(_, missed)] = by_finding(scene.project_id)[target.id]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    await transition(db_factory, scene, target.id, "analyzing")  # taken back
    # Every close is "older" than a retention that ends tomorrow.
    monkeypatch.setattr(task_module, "finding_history_retention_days", lambda: -1)
    task_module.finding_episode_retention_task.apply().get()
    assert [e.episode_no for e in episodes(finding_id=target.id)] == [1, 2]
    judge_on(today() + timedelta(days=400))
    assert by_finding(scene.project_id)[target.id] == [(1, missed)]
    await aupload(scene.project_id, WITHOUT, hours=24 * 19)  # the chain closes
    task_module.finding_episode_retention_task.apply().get()
    assert episodes(finding_id=target.id) == []
    assert target.id not in by_finding(scene.project_id)


async def test_a_switch_close_keeps_its_deadline_and_never_changes_it(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H3: ``due_on_at_close`` only on a switch's close, set by the
    close and refused after it (0141's trigger guards the closed row)."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    episode = _episode(scene, closed_days_ago=None)
    with sync_session_scope() as session, pytest.raises(IntegrityError):
        session.execute(update(E).where(E.id == episode).values(due_on_at_close=date(2027, 1, 1)))
        session.commit()
    closed = _episode(scene, closed_days_ago=3)
    with sync_session_scope() as session, pytest.raises(DBAPIError, match="not changed"):
        session.execute(update(E).where(E.id == closed).values(due_on_at_close=date(2027, 1, 1)))
        session.commit()


async def test_a_reopening_past_its_chain_deadline_is_missed_that_day(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H3, L3: the scan's fix was in time; a person reopens it after
    the deadline, and the reopening itself writes ``missed`` on the first
    deadline, with no hourly run."""
    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(scene.project_id, WITHOUT, hours=1)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    first_due = START + timedelta(days=5)
    assert first_due < today()
    [(_, met)] = by_finding(scene.project_id)[target.id]
    await transition(db_factory, scene, target.id, "analyzing")
    (_, kept), (number, missed) = by_finding(scene.project_id)[target.id]
    assert (kept, number) == (met, 2)
    assert (missed.outcome, missed.due_on, missed.decided_on, missed.overdue_at_start) == (
        "missed",
        first_due,
        today(),
        False,
    )


async def test_the_policy_deadline_is_the_refreshed_one(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``policy_due_on`` (a switch's kept deadline) repeats the refresh's
    formula: equal on every tracked row the refresh gave a deadline."""
    from services.security_finding_sla import policy_due_on

    window(monkeypatch, 17)
    await aupload(scene.project_id, CHECKOV, hours=0)
    with sync_session_scope() as session:
        pairs = session.execute(
            select(SecurityFinding.due_on, policy_due_on("iac")).where(
                SecurityFinding.project_id == scene.project_id,
                SecurityFinding.due_on.is_not(None),
            )
        ).all()
    assert pairs
    assert all(due == policy for due, policy in pairs)
    assert {due for due, _ in pairs} == {START + timedelta(days=17)}


async def test_retention_keeps_only_what_a_reopening_continues(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H1: an old episode stays for a later open one only when that
    one continues it (a reversal from the same start); a seeded episode
    from an unknown start, or a reopening from another start, does not keep
    it."""
    from services.finding_episodes import prune_episodes

    old = 1200
    unknown = uuid.uuid4()
    first = _episode(
        scene, closed_days_ago=old, finding_id=unknown, cause="seeded", measured_from=None
    )
    _episode(
        scene,
        closed_days_ago=None,
        finding_id=unknown,
        episode_no=2,
        cause="seeded",
        measured_from=None,
    )
    other = uuid.uuid4()
    second = _episode(scene, closed_days_ago=old, finding_id=other)
    _episode(
        scene,
        closed_days_ago=None,
        finding_id=other,
        episode_no=2,
        cause="reversed_by_person",
        measured_from=None,
    )
    linked = uuid.uuid4()
    start = datetime.now(tz=UTC) - timedelta(days=1300)
    third = _episode(
        scene,
        closed_days_ago=old,
        finding_id=linked,
        measured_from=start,
        close_kind="closed_by_person",
    )
    _episode(
        scene,
        closed_days_ago=None,
        finding_id=linked,
        episode_no=2,
        cause="reversed_by_person",
        measured_from=start,
    )
    with sync_session_scope() as session:
        prune_episodes(session)
    left = {e.id for e in episodes(project_id=scene.project_id)}
    assert (first in left, second in left, third in left) == (False, False, True)


async def test_a_finding_without_target_rows_is_not_waiting_for_a_hold(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review H2: only a held resolution makes a finding wait; one with no
    target rows at all (none recorded) is judged."""
    from models import SecurityFindingTarget

    window(monkeypatch, 5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = with_deadline(scene.project_id)[0]
    with sync_session_scope() as session:
        session.execute(
            delete(SecurityFindingTarget).where(SecurityFindingTarget.finding_id == target.id)
        )
        session.commit()
    judge_on(today())
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert row.outcome == "missed"


async def test_a_seeded_episode_after_another_does_not_supersede_it(scene: Scene) -> None:
    """Review L3: readers leave out only a row a reopening continued; two
    episodes from an unknown start, the later one not a reversal, keep the
    earlier row counted."""
    finding = uuid.uuid4()
    first = _episode(
        scene, closed_days_ago=3, finding_id=finding, cause="seeded", measured_from=None
    )
    _episode(
        scene,
        closed_days_ago=None,
        finding_id=finding,
        episode_no=2,
        cause="seeded",
        measured_from=None,
    )
    met = _outcome(scene, first, today(), outcome="met")
    with sync_session_scope() as session:
        superseded = session.execute(
            select(func.count()).select_from(O).where(O.id == met, fd.superseded())
        ).scalar_one()
    assert superseded == 0


# ---------------------------------------------------------------------------
# Re-check of the review fixes (A to E)
# ---------------------------------------------------------------------------


def _open_hold(project_id: uuid.UUID) -> uuid.UUID:
    from models import SecurityFindingHold

    with sync_session_scope() as session:
        found = session.execute(
            select(SecurityFindingHold.id).where(
                SecurityFindingHold.project_id == project_id,
                SecurityFindingHold.status == "open",
            )
        ).scalar_one()
    return uuid.UUID(str(found))


def _decide_hold(project_id: uuid.UUID, actor_id: uuid.UUID, action: str) -> None:
    """The hold service's own step (``dismiss_hold``, ``release_hold``)."""
    from services import security_finding_holds as holds
    from services.security_finding_ingest import AuditBatch

    with sync_session_scope() as session:
        decide_hold = holds.dismiss_hold if action == "dismiss" else holds.release_hold
        decide_hold(
            session,
            _open_hold(project_id),
            actor_id=actor_id,
            justification="the reviewer checked the resource by hand",
            audit=AuditBatch(None),
        )
        session.commit()


def _kept(finding_id: uuid.UUID) -> date | None:
    [episode] = [e for e in episodes(finding_id=finding_id) if e.recorded_at is None]
    found: date | None = episode.due_on_held
    return found


async def _move_deadline(
    change: str, scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: Any, target: Any
) -> None:
    from services.security_finding_sla import refresh_all

    if change == "exception":
        await _pausing_exception(db_factory, scene, target.id)
        return
    if change == "sla_days":
        window(monkeypatch, 900)
    else:
        with sync_session_scope() as session:
            session.execute(
                update(SecurityFinding)
                .where(SecurityFinding.id == target.id)
                .values(severity="info")
            )
            session.commit()
    assert refresh_all(today=today()).failed == 0


@pytest.mark.parametrize("change", ["exception", "sla_days", "severity"])
async def test_a_held_finding_keeps_its_passed_deadline_and_its_dismissal_is_missed(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Re-check A: a finding waiting for a held resolution cannot be judged
    when its passed deadline moves, so its episode keeps that deadline; the
    dismissed hold is then missed on it, not on the moved one."""
    window(monkeypatch, 5)
    passed = START + timedelta(days=5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=1
    )
    target = [f for f in gone_findings(scene.project_id) if f.due_on == passed][0]
    await _move_deadline(change, scene, db_factory, monkeypatch, target)
    moved = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert moved.due_on is None or moved.due_on > today()
    assert _kept(target.id) == passed
    assert target.id not in by_finding(scene.project_id)  # still waiting
    _decide_hold(scene.project_id, scene.admin.id, "dismiss")
    refresh_and_judge()
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on, row.decided_on) == ("missed", passed, today())


async def test_a_held_resolution_released_after_its_kept_deadline_is_missed(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check A: the release resolves at the held run's time, which is
    after the deadline kept for it; more SLA days since then do not make
    it ``met``."""
    window(monkeypatch, 5)
    passed = START + timedelta(days=5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=24 * 6
    )
    held = [f for f in gone_findings(scene.project_id) if f.due_on == passed]
    assert held
    window(monkeypatch, 900)
    from services.security_finding_sla import refresh_all

    assert refresh_all(today=today()).failed == 0
    assert {_kept(f.id) for f in held} == {passed}
    _decide_hold(scene.project_id, scene.admin.id, "release")
    found = by_finding(scene.project_id)
    for finding in held:
        [(_, row)] = found[finding.id]
        assert (row.outcome, row.due_on) == ("missed", passed)


async def test_a_held_resolution_released_before_its_deadline_is_met_when_the_deadline_shortens(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check of bffe7e0c, A: a passed deadline that moves earlier is kept
    too. Due on day 5, resolved (held) on day 4, then fewer SLA days put
    the deadline on day 3: the release is ``met`` on day 5, not ``missed``
    on day 3."""
    from services.security_finding_sla import refresh_all

    window(monkeypatch, 5)
    passed = START + timedelta(days=5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=24 * 4
    )
    held = [f for f in gone_findings(scene.project_id) if f.due_on == passed]
    assert held
    window(monkeypatch, 3)
    assert refresh_all(today=today()).failed == 0
    moved = {f.id: f.due_on for f in findings_of(scene.project_id)}
    assert {moved[f.id] for f in held} == {START + timedelta(days=3)}
    assert {_kept(f.id) for f in held} == {passed}
    _decide_hold(scene.project_id, scene.admin.id, "release")
    found = by_finding(scene.project_id)
    for finding in held:
        [(_, row)] = found[finding.id]
        assert (row.outcome, row.due_on) == ("met", passed)


async def test_a_passed_deadline_moved_earlier_is_missed_on_the_deadline_in_force(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check of bffe7e0c, A: an open finding not held, due on day 5, is
    judged before fewer SLA days move its deadline to day 3, so the miss
    names day 5 and comes from the refresh itself."""
    from services.security_finding_sla import refresh_all

    window(monkeypatch, 5)
    passed = START + timedelta(days=5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in findings_of(scene.project_id) if f.due_on == passed][0]
    window(monkeypatch, 3)
    assert refresh_all(today=today()).failed == 0
    moved = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert moved.due_on == START + timedelta(days=3)
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on) == ("missed", passed)
    refresh_and_judge()
    assert len(by_finding(scene.project_id)[target.id]) == 1


async def test_the_kept_deadline_is_written_once(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check A: a second move keeps the first deadline, and the column
    refuses a change once set (its trigger)."""
    from services.security_finding_sla import refresh_all

    window(monkeypatch, 5)
    passed = START + timedelta(days=5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    await aupload(
        scene.project_id, _variant(fx.CHECKOV, _without_rule, _version("3.4.12")), hours=1
    )
    target = [f for f in gone_findings(scene.project_id) if f.due_on == passed][0]
    window(monkeypatch, 900)
    assert refresh_all(today=today()).failed == 0
    window(monkeypatch, 5)  # back, earlier than today
    assert refresh_all(today=today()).failed == 0
    window(monkeypatch, 1000)  # and later again
    assert refresh_all(today=today()).failed == 0
    assert _kept(target.id) == passed
    with (
        sync_session_scope() as session,
        pytest.raises(DBAPIError, match="the deadline kept for a held resolution is not changed"),
    ):
        session.execute(
            update(E)
            .where(E.finding_id == target.id, E.recorded_at.is_(None))
            .values(due_on_held=passed + timedelta(days=1))
        )
    with sync_session_scope() as session:
        session.execute(
            update(E)
            .where(E.finding_id == target.id, E.recorded_at.is_(None))
            .values(due_on_held=passed)
        )  # the same value is no change
        session.rollback()


async def test_a_chain_deadline_ahead_is_not_a_candidate_whatever_the_finding_shows(
    scene: Scene, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check C: the candidates use the chain's deadline, as the decision
    does. A reopened chain whose deadline is ahead is not read every hour
    because the finding's own deadline is past."""
    from services.security_finding_sla import refresh_all

    window(monkeypatch, 30)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in gone_findings(scene.project_id) if f.due_on is not None][0]
    await transition(db_factory, scene, target.id, "analyzing")
    await transition(db_factory, scene, target.id, "fixed")
    await transition(db_factory, scene, target.id, "analyzing")  # taken back
    window(monkeypatch, 5)  # the finding's own deadline is now past
    assert refresh_all(today=today()).failed == 0
    moved = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert moved.due_on is not None and moved.due_on < today()
    with sync_session_scope() as session:
        found = session.execute(fd._candidates(today()).where(E.finding_id == target.id)).all()
    assert found == []
    with sync_session_scope() as session:
        found = session.execute(
            fd._candidates(START + timedelta(days=31)).where(E.finding_id == target.id)
        ).all()
    assert len(found) == 1  # the chain's own deadline passed


async def test_the_candidate_chain_deadline_stops_where_the_chain_does(scene: Scene) -> None:
    """Re-check C: the SQL chain deadline follows :func:`fd._chains`: a
    close the record did not see, another start, a missing episode number or
    an opening that is not a reversal ends it."""
    ahead, behind = today() + timedelta(days=10), today() - timedelta(days=10)

    def chain_due(episode_id: uuid.UUID) -> Any:
        with sync_session_scope() as session:
            return session.execute(
                select(fd._chain_due()).select_from(E).where(E.id == episode_id)
            ).scalar_one()

    def two(first_kind: str, second: dict[str, Any], *, number: int = 2) -> uuid.UUID:
        finding = uuid.uuid4()
        start = datetime.now(tz=UTC) - timedelta(days=100)
        first = _episode(
            scene,
            closed_days_ago=50,
            finding_id=finding,
            measured_from=start,
            close_kind=first_kind,
        )
        with sync_session_scope() as session:
            session.execute(
                insert(O).values(
                    episode_id=first,
                    project_id=scene.project_id,
                    group_id=scene.group_id,
                    check_type="iac",
                    severity="high",
                    due_on=ahead,
                    outcome="met",
                    decided_on=today(),
                )
            )
            session.commit()
        return _episode(
            scene,
            closed_days_ago=None,
            finding_id=finding,
            episode_no=number,
            measured_from=second.get("measured_from", start),
            cause=second.get("cause", "reversed_by_person"),
        )

    assert chain_due(two("fixed_by_scan", {})) == ahead
    assert chain_due(two("closed_unrecorded", {})) is None
    assert chain_due(two("fixed_by_scan", {"measured_from": None})) is None
    assert chain_due(two("fixed_by_scan", {}, number=3)) is None  # number 2 is gone
    assert chain_due(two("fixed_by_scan", {"cause": "recurred"})) is None
    # The earliest member gives the deadline, and a member without a row
    # gives the one kept for a hold before the one kept at a switch's close.
    finding = uuid.uuid4()
    start = datetime.now(tz=UTC) - timedelta(days=100)
    for number, due in ((1, ahead), (2, behind)):
        member = _episode(
            scene,
            closed_days_ago=60 - number,
            finding_id=finding,
            episode_no=number,
            cause="first_detected" if number == 1 else "reversed_by_person",
            measured_from=start,
        )
        _outcome(scene, member, today(), outcome="met", due_on=due)
    last = _episode(
        scene,
        closed_days_ago=None,
        finding_id=finding,
        episode_no=3,
        cause="reversed_by_person",
        measured_from=start,
    )
    assert chain_due(last) == ahead
    finding = uuid.uuid4()
    _episode(
        scene,
        closed_days_ago=50,
        finding_id=finding,
        measured_from=start,
        close_kind="closed_by_config",
        due_on_at_close=ahead,
        due_on_held=behind,
    )
    reopened = _episode(
        scene,
        closed_days_ago=None,
        finding_id=finding,
        episode_no=2,
        cause="reversed_by_config",
        measured_from=start,
    )
    assert chain_due(reopened) == behind


async def test_retention_removes_a_chain_in_one_transaction(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check B: a run stopped after its first batch never leaves part of
    an expired chain (the later episode would be judged again without the
    earlier ``missed``)."""
    import services.finding_episodes as fe

    finding = uuid.uuid4()
    first = _episode(scene, closed_days_ago=1200, finding_id=finding)
    _outcome(scene, first, START)
    _episode(
        scene,
        closed_days_ago=1150,
        finding_id=finding,
        episode_no=2,
        cause="reversed_by_person",
        measured_from=next(e for e in episodes(finding_id=finding)).measured_from,
    )

    class Stop(Exception):
        pass

    class StopAfterFirstBatch:
        def __getattr__(self, name: str) -> Any:
            import structlog

            return getattr(structlog.get_logger("finding_episodes"), name)

        def info(self, event: str, **_: Any) -> None:
            if event == "finding_episodes.retention.batch":
                raise Stop

    monkeypatch.setattr(fe, "log", StopAfterFirstBatch())
    # Other tests' expired episodes may come first: stop after every batch
    # until this chain goes, and it is whole or gone at each stop.
    for _ in range(1000):
        with sync_session_scope() as session, pytest.raises(Stop):
            fe.prune_episodes(session, retention_days=1095, batch_size=1)
        left = len(episodes(finding_id=finding))
        assert left in (0, 2)
        if not left:
            break
    assert episodes(finding_id=finding) == []


async def test_retention_builds_the_whole_findings_once_per_batch(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check of bffe7e0c, Low: the findings removed whole are a set built
    once per batch, not rebuilt for every locked episode (1,000 findings of
    100 episodes would be 100,000 rebuilds)."""
    import builtins

    import services.finding_episodes as fe

    finding = uuid.uuid4()
    for no in range(1, 6):
        _episode(scene, closed_days_ago=1200 - no, finding_id=finding, episode_no=no)
    built: list[int] = []

    def counting(*args: Any) -> set[Any]:
        built.append(1)
        return builtins.set(*args)

    monkeypatch.setattr(fe, "set", counting, raising=False)
    with sync_session_scope() as session:
        fe.prune_episodes(session, retention_days=1095, batch_size=1000)
    assert episodes(finding_id=finding) == []
    assert len(built) <= 1


async def test_retention_leaves_a_chain_whole_while_another_transaction_holds_part(
    scene: Scene,
) -> None:
    """Re-check B: one episode of the chain locked elsewhere, so none of the
    finding goes this run; another finding does."""
    import services.finding_episodes as fe

    finding = uuid.uuid4()
    first = _episode(scene, closed_days_ago=1200, finding_id=finding)
    start = next(e for e in episodes(finding_id=finding)).measured_from
    second = _episode(
        scene,
        closed_days_ago=1150,
        finding_id=finding,
        episode_no=2,
        cause="reversed_by_person",
        measured_from=start,
    )
    alone = _episode(scene, closed_days_ago=1200)
    with sync_session_scope() as holder:
        holder.execute(select(E.id).where(E.id == second).with_for_update()).all()
        with sync_session_scope() as session:
            fe.prune_episodes(session, retention_days=1095)
        holder.rollback()
    with sync_session_scope() as session:
        left = set(session.execute(select(E.id).where(E.id.in_([first, second, alone]))).scalars())
    assert left == {first, second}


async def test_a_refresh_that_cannot_record_the_miss_does_not_move_the_deadline(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-check E: the judging before a move is not guarded on purpose. If
    the miss cannot be written, the refresh of the pair fails and the passed
    deadline stays, so the next pass still decides on it. Catching the error
    in ``refresh_pair`` would move the deadline with no outcome, which is
    the loss the hook exists to prevent."""
    window(monkeypatch, 5)
    passed = START + timedelta(days=5)
    await aupload(scene.project_id, CHECKOV, hours=0)
    target = [f for f in findings_of(scene.project_id) if f.due_on == passed][0]

    def broken(*_: Any, **__: Any) -> fd.Tally:
        raise RuntimeError("the outcome table cannot be written")

    from services.security_finding_sla import refresh_all, refresh_pair

    working = fd.judge_before_move
    monkeypatch.setattr(fd, "judge_before_move", broken)
    window(monkeypatch, 900)
    with sync_session_scope() as session, pytest.raises(RuntimeError, match="cannot be written"):
        refresh_pair(session, scene.project_id, "iac", today=today())
    stayed = next(f for f in findings_of(scene.project_id) if f.id == target.id)
    assert stayed.due_on == passed
    # The pass records the pair it could not refresh, so the judging after
    # it leaves the pair out (re-check D).
    summary = refresh_all(today=today())
    assert (scene.project_id, "iac") in summary.left
    assert len(summary.left) == summary.failed + summary.busy
    # Only the hook goes back: undo() would also take back the switch the
    # environment fixture turned on.
    monkeypatch.setattr(fd, "judge_before_move", working)
    assert refresh_all(today=today()).failed == 0
    [(_, row)] = by_finding(scene.project_id)[target.id]
    assert (row.outcome, row.due_on) == ("missed", passed)


async def test_a_switch_close_keeps_a_deadline_a_late_pause_did_not_take_back(
    scene: Scene,
) -> None:
    """Re-check E: at a switch's close with no deadline on the row, the
    policy's deadline stands when the pause started after it; a pause that
    started in time gives none. One statement for the check type, not one
    per finding."""
    from sqlalchemy import event

    import services.finding_episodes as fe

    await aupload(scene.project_id, CHECKOV, hours=0)
    late, early = [f for f in findings_of(scene.project_id) if f.due_on is not None][:2]
    assert late.due_on is not None
    with sync_session_scope() as session:
        for finding, started in ((late, late.due_on + timedelta(days=1)), (early, START)):
            session.execute(
                update(SecurityFinding)
                .where(SecurityFinding.id == finding.id)
                .values(
                    due_on=None,
                    active_exception_id=await _exception_row(scene, finding.id),
                    sla_paused_on=started,
                    sla_paused_until=today() + timedelta(days=30),
                )
            )
        session.commit()
    import dataclasses

    statements: list[Any] = []

    def sent(state: Any) -> None:
        statements.append(state)

    with sync_session_scope() as session:
        after = fe._load_after(session, [late.id, early.id])
        event.listen(session, "do_orm_execute", sent)
        switch = fe.EpisodeEvent(
            finding_id=late.id, was_open=True, source=fe.SOURCE_SCAN, at=T0, by_config=True
        )
        kept = fe._due_at_switch_close(
            session,
            [
                (switch, after[late.id]),
                (dataclasses.replace(switch, finding_id=early.id), after[early.id]),
            ],
        )
        event.remove(session, "do_orm_execute", sent)
        session.rollback()
    assert kept == {late.id: late.due_on, early.id: None}
    assert len(statements) == 2  # the day, then one read for the check type


async def _exception_row(scene: Scene, finding_id: uuid.UUID) -> uuid.UUID:
    with sync_session_scope() as session:
        found = session.execute(
            insert(FindingException)
            .values(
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
            .returning(FindingException.id)
        ).scalar_one()
        session.commit()
    return uuid.UUID(str(found))
