# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The deadline outcome record (stage 5, unit 5-01b). Sync SQLAlchemy.

Each finding episode (:mod:`services.finding_episodes`) gets at most one row
in ``security_finding_deadline_outcomes``, written once, when its outcome is
known, and never changed (a trigger refuses every ``UPDATE``). Nothing at all
while ``FINDING_HISTORY_ENABLED`` is off.

When a row is written
---------------------
The rule (coordinator decision of the 5-01b review): an outcome is fixed by
the deadline in force when it passed. A change that lands after the
deadline (an exception approved, more SLA days, another severity, a
baseline source switch) does not move it.

* At the close of an episode, in the transaction of the finding write
  (:func:`record_close_outcomes`, called by
  :func:`services.finding_episodes.record_episodes`):

  - a fix (``fixed_by_scan``, ``fixed_by_person``) on or before the
    deadline's last day is ``met``;
  - a person's other close on or before it is ``closed_by_person``, never
    ``met`` (D5-8);
  - any close after the deadline is ``missed``: the outcome does not depend
    on whether the hourly judging ran before the close;
  - a close while an exception pauses the clock (:func:`pause_in_force` on
    the day, the rule of the judging) is ``paused``, with no deadline, but
    only when the pause started on or before the deadline: a pause that
    starts after it does not take it back;
  - a released hold closes with its run's time, so a resolution held past
    the deadline but seen before it is ``met``.

  No row for a switch's close (``closed_by_config``), a close the record did
  not see (``closed_unrecorded``), a resolution context left out of time to
  remediate
  (:data:`~models.security_finding_vocab.RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR`),
  or a finding without a deadline (a severity with no window, a row the SLA
  does not track) and no chain deadline.

* Before a deadline that passed moves (:func:`judge_before_move`, called by
  :func:`services.security_finding_sla.refresh_pair` before its update): a
  finding whose deadline is before today and would become NULL or later is
  judged on the deadline still in force, in the refresh's transaction. A
  finding waiting for a held resolution cannot be judged yet; its open
  episode keeps that deadline (``security_finding_episodes.due_on_held``,
  written once), and the episode's deadline is that one from then on.
  When the miss cannot be recorded the refresh fails and the deadline
  stays.

* From the hourly deadline refresh (:func:`judge_deadlines`, after
  :func:`services.security_finding_sla.refresh_all`, leaving out the pairs
  that refresh left busy or failed): an open episode whose deadline passed
  is ``missed``, unless a pause that started in time stops the clock or the
  finding is waiting for a held resolution (:func:`pending_hold`: a target
  holds one and no target shows the finding; a target where it is absent
  does not count as open). Such a finding is not judged; when the hold is
  released the close compares the run's ``resolved_at`` with the episode's
  deadline, and when it is dismissed the next run judges it. The
  candidates are read on the deadline the decision uses (the chain's, else
  the episode's: :func:`_chain_due`).

* At a reopening (:func:`judge_findings`, called by ``record_episodes``): a
  reversal whose chain deadline already passed is ``missed`` that day.

* ``overdue_at_start``: an episode that opened as a recurrence or by the
  seeding of the record when its deadline had already passed. No time was
  given, so it is ``missed`` and the flag sets it beside the ratio.

Reversal chains
---------------
An episode opened as a reversal (``reversed_by_person``,
``reversed_by_config``) from the same ``measured_from`` as the closed
episode just before it continues that episode (:func:`continues`): a
reversed close, and a person reopening a scan's fix alike. Such a chain has
one deadline, its first one:

* the new episode is judged against the deadline of the earliest episode of
  the chain that has one: the ``due_on`` of its row, else the deadline kept
  for a held resolution (``due_on_held``), else for a switch's close the
  deadline in force at that close (``due_on_at_close``); else the
  episode's own.
  Never a fresh deadline from the reversal time, and whatever the finding's
  deadline is now. It is never ``overdue_at_start``: time was given;
* when an earlier episode of the chain is ``missed``, that row stands and
  the new episode writes none;
* an earlier ``met``, ``closed_by_person`` or ``paused`` row stays as written
  (rows never change); readers leave it out (:func:`superseded`), and the new
  episode writes its own.

So a false ``fixed`` that a person or a scan takes back cannot avoid a miss,
and neither can a baseline source switch closing a finding and switching
back.

Retention. A row leaves only with its episode (the foreign key's cascade),
and the episode retention removes a reversal chain only whole
(:func:`services.finding_episodes.prune_episodes`), so a chain's ``missed``
is never removed while an episode that would be judged again without it
stays. There is no separate outcome prune and the app role has no DELETE.

Readers (unit 5-04)
-------------------
The SLA compliance ratio is ``met / (met + missed)`` over the rows
:func:`counted_in_ratio` keeps, by ``decided_on`` (D5-8). Beside it, as
counts: ``closed_by_person``, ``paused``, ``overdue_at_start``, the rows
:func:`superseded` leaves out, and the open episodes waiting for a held
resolution.

Locks. Every decision runs with the finding's row locked: the writers hold it
already, :func:`judge_findings` takes it ``FOR UPDATE``, the hourly judging
takes it ``FOR UPDATE SKIP LOCKED`` and then the project ``FOR SHARE SKIP
LOCKED`` (the order of the seeding in 5-01a), and re-reads the archive under
that lock. An archived project is not judged; when it is restored, the first
hourly run after it writes the deadlines that passed meanwhile as
``missed``, on that day.

One row per episode: the unique ``episode_id`` and ``ON CONFLICT DO
NOTHING``, and the counters come from ``RETURNING``, so a second run or a
close racing the judging writes and counts nothing twice.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, NamedTuple

import structlog
from sqlalchemy import and_, case, exists, func, literal, null, or_, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql.elements import ColumnElement

from core.config import finding_history_enabled
from models import Project, SecurityFinding, SecurityFindingTarget
from models.security_finding_deadline_outcome import SecurityFindingDeadlineOutcome
from models.security_finding_episode import SecurityFindingEpisode
from models.security_finding_vocab import (
    DEADLINE_CLOSED_BY_PERSON,
    DEADLINE_MET,
    DEADLINE_MISSED,
    DEADLINE_PAUSED,
    EPISODE_CLOSED_BY_PERSON,
    EPISODE_CLOSED_UNRECORDED,
    EPISODE_FIXED_BY_PERSON,
    EPISODE_FIXED_BY_SCAN,
    EPISODE_RECURRED,
    EPISODE_REVERSED_BY_CONFIG,
    EPISODE_REVERSED_BY_PERSON,
    EPISODE_SEEDED,
    RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR,
    TARGET_STATE_HELD,
    TARGET_STATE_PRESENT,
)
from services.security_finding_sla import open_condition, pause_in_force

log = structlog.get_logger("finding_deadlines")

F = SecurityFinding
E = SecurityFindingEpisode
O = SecurityFindingDeadlineOutcome  # noqa: E741 - the table's one-letter alias
T = SecurityFindingTarget

#: Rows per statement.
BATCH_SIZE = 1000

#: Closes judged against the deadline; every other close writes no row.
JUDGED_CLOSE_KINDS: tuple[str, ...] = (
    EPISODE_FIXED_BY_SCAN,
    EPISODE_FIXED_BY_PERSON,
    EPISODE_CLOSED_BY_PERSON,
)
#: Openings that continue the episode they take back.
REVERSAL_CAUSES: tuple[str, ...] = (EPISODE_REVERSED_BY_PERSON, EPISODE_REVERSED_BY_CONFIG)
#: Openings that may find their deadline already passed (``overdue_at_start``).
LATE_START_CAUSES: tuple[str, ...] = (EPISODE_RECURRED, EPISODE_SEEDED)


def _chunks(items: Sequence[Any]) -> Iterable[Sequence[Any]]:
    for start in range(0, len(items), BATCH_SIZE):
        yield items[start : start + BATCH_SIZE]


def _utc_day(at: datetime) -> date:
    return at.astimezone(UTC).date()


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------


class Decision(NamedTuple):
    outcome: str
    due_on: date | None
    overdue_at_start: bool


@dataclass(frozen=True)
class Chain:
    """What the earlier episodes of a reversal chain decided."""

    #: The episode starts its chain (no reversal links it to an earlier one).
    root: bool = True
    #: An earlier episode of the chain is ``missed``: nothing more is written.
    closed: bool = False
    #: The deadline of the earliest episode of the chain that has one: the
    #: ``due_on`` of its row, or the deadline in force at a switch's close.
    due_on: date | None = None


def decide(
    *,
    open_cause: str,
    opened_at: datetime,
    chain: Chain,
    due_on: date | None,
    paused: bool,
    paused_on: date | None,
    today: date,
    close_kind: str | None = None,
    resolution_context: str | None = None,
    resolved_at: datetime | None = None,
) -> Decision | None:
    """The row an episode gets now, or None (module docstring). ``due_on``
    is the finding's; ``paused`` is :func:`pause_in_force` on ``today`` and
    ``paused_on`` the day the finding's pause started (None: no refresh saw
    it yet, so it starts today). ``close_kind`` None asks about an open
    episode on ``today``."""
    if chain.closed:
        return None
    closing = close_kind is not None
    if closing:
        if close_kind not in JUDGED_CLOSE_KINDS:
            return None
        if resolution_context in RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR:
            return None
    # A chain has one deadline, its first (module docstring), whatever the
    # finding's deadline is now.
    deadline = chain.due_on if chain.due_on is not None else due_on
    if paused:
        started = paused_on if paused_on is not None else today
        # A pause that starts after the deadline does not take it back.
        if deadline is None or started <= deadline:
            return Decision(DEADLINE_PAUSED, None, False) if closing else None
    if deadline is None:
        return None  # no deadline for this finding
    # A reversal never starts late: it continues an episode that was given
    # the time (a chain's later episodes all open as reversals).
    late_start = open_cause in LATE_START_CAUSES and _utc_day(opened_at) > deadline
    if not closing:
        if deadline >= today:
            return None
        return Decision(DEADLINE_MISSED, deadline, late_start)
    assert resolved_at is not None
    if late_start or _utc_day(resolved_at) > deadline:
        return Decision(DEADLINE_MISSED, deadline, late_start)
    if close_kind == EPISODE_CLOSED_BY_PERSON:
        return Decision(DEADLINE_CLOSED_BY_PERSON, deadline, False)
    return Decision(DEADLINE_MET, deadline, False)


class _Link(NamedTuple):
    episode_no: int
    open_cause: str
    measured_from: datetime | None
    close_kind: str | None
    due_on_at_close: date | None
    due_on_held: date | None
    outcome: str | None
    due_on: date | None

    @property
    def deadline(self) -> date | None:
        """The deadline this episode gives its chain (the order of
        :func:`_chain_due`): its row's, else the one kept for a held
        resolution, else the one kept at a switch's close."""
        for value in (self.due_on, self.due_on_held, self.due_on_at_close):
            if value is not None:
                return value
        return None


def continues(previous_close_kind: str | None, previous_from: Any, cause: str, from_: Any) -> bool:
    """An episode opened by ``cause`` with ``from_`` continues the closed
    episode just before it: a reopening that carried its start on. This
    covers a reversed close and a person reopening a scan's fix alike; a
    close the record did not see starts nothing to continue."""
    return (
        cause in REVERSAL_CAUSES
        and previous_close_kind is not None
        and previous_close_kind != EPISODE_CLOSED_UNRECORDED
        and previous_from == from_
    )


def _chains(
    session: Session, episodes: Sequence[tuple[uuid.UUID, uuid.UUID, int, str, datetime | None]]
) -> dict[uuid.UUID, Chain]:
    """The chain of each episode ``(episode id, finding id, episode_no,
    open_cause, measured_from)``. An episode opened otherwise than by a
    reversal starts its chain; no statement is sent for it."""
    found: dict[uuid.UUID, Chain] = {}
    asking = [row for row in episodes if row[3] in REVERSAL_CAUSES]
    for row in episodes:
        found[row[0]] = Chain()
    if not asking:
        return found
    links: dict[uuid.UUID, dict[int, _Link]] = {}
    for batch in _chunks(sorted({row[1] for row in asking})):
        rows = session.execute(
            select(
                E.finding_id,
                E.episode_no,
                E.open_cause,
                E.measured_from,
                E.close_kind,
                E.due_on_at_close,
                E.due_on_held,
                O.outcome,
                O.due_on,
            )
            .outerjoin(O, O.episode_id == E.id)
            .where(E.finding_id.in_(list(batch)))
        ).all()
        for r in rows:
            links.setdefault(r.finding_id, {})[r.episode_no] = _Link(*r[1:])
    for episode_id, finding_id, number, cause, measured_from in asking:
        mine = links.get(finding_id, {})
        members: list[_Link] = []
        current_cause, current_from, n = cause, measured_from, number
        while True:
            previous = mine.get(n - 1)
            if previous is None or not continues(
                previous.close_kind, previous.measured_from, current_cause, current_from
            ):
                break
            members.append(previous)
            current_cause, current_from, n = (
                previous.open_cause,
                previous.measured_from,
                previous.episode_no,
            )
        if not members:
            continue
        earliest_due = next((m.deadline for m in reversed(members) if m.deadline is not None), None)
        found[episode_id] = Chain(
            root=False,
            closed=any(m.outcome == DEADLINE_MISSED for m in members),
            due_on=earliest_due,
        )
    return found


class Tally(NamedTuple):
    written: int
    missed: int
    overdue_at_start: int


def _insert(session: Session, rows: Sequence[dict[str, Any]]) -> Tally:
    written = missed = overdue = 0
    for chunk in _chunks(list(rows)):
        returned = session.execute(
            pg_insert(O)
            .values(list(chunk))
            .on_conflict_do_nothing(index_elements=[O.episode_id])
            .returning(O.outcome, O.overdue_at_start)
        ).all()
        written += len(returned)
        missed += sum(1 for r in returned if r.outcome == DEADLINE_MISSED)
        overdue += sum(1 for r in returned if r.overdue_at_start)
    return Tally(written, missed, overdue)


def _row(
    episode_id: uuid.UUID,
    finding: Any,
    decision: Decision,
    today: date,
) -> dict[str, Any]:
    return {
        "episode_id": episode_id,
        "project_id": finding.project_id,
        "group_id": finding.group_id,
        "check_type": finding.check_type,
        "severity": finding.severity,
        "due_on": decision.due_on,
        "outcome": decision.outcome,
        "overdue_at_start": decision.overdue_at_start,
        "decided_on": today,
    }


# ---------------------------------------------------------------------------
# At a close
# ---------------------------------------------------------------------------


class ClosedEpisode(NamedTuple):
    """An episode :func:`services.finding_episodes.record_episodes` just
    closed, as its ``UPDATE ... RETURNING`` gives it."""

    id: uuid.UUID
    finding_id: uuid.UUID
    episode_no: int
    opened_at: datetime
    open_cause: str
    measured_from: datetime | None
    close_kind: str
    resolution_context: str | None
    resolved_at: datetime
    #: The deadline kept while a held resolution was pending
    #: (``security_finding_episodes.due_on_held``).
    due_on_held: date | None = None


class FindingState(NamedTuple):
    """The finding as the deciding transaction reads it."""

    project_id: uuid.UUID
    group_id: uuid.UUID
    check_type: str
    severity: str
    due_on: date | None
    #: The day the recorded pause started (``sla_paused_on``).
    paused_on: date | None
    archived: bool


def _pauses(session: Session, finding_ids: Sequence[uuid.UUID], today: date) -> set[uuid.UUID]:
    """The findings an exception pauses on ``today`` (:func:`pause_in_force`,
    the rule of the hourly judging)."""
    paused: set[uuid.UUID] = set()
    for batch in _chunks(sorted(set(finding_ids))):
        paused.update(
            session.execute(
                select(F.id).where(F.id.in_(list(batch)), pause_in_force(today))
            ).scalars()
        )
    return paused


def record_close_outcomes(
    session: Session,
    closed: Sequence[ClosedEpisode],
    findings: dict[uuid.UUID, FindingState],
) -> Tally:
    """Write the outcome of episodes closed in this transaction (module
    docstring). The caller holds the findings' row locks; an archived
    project is not judged."""
    if not closed or not finding_history_enabled():
        return Tally(0, 0, 0)
    now = session.execute(select(func.now())).scalar_one()
    today = _utc_day(now)
    chains = _chains(
        session,
        [(c.id, c.finding_id, c.episode_no, c.open_cause, c.measured_from) for c in closed],
    )
    paused = _pauses(session, [c.finding_id for c in closed], today)
    rows: list[dict[str, Any]] = []
    for episode in closed:
        finding = findings.get(episode.finding_id)
        if finding is None or finding.archived:
            continue
        decision = decide(
            open_cause=episode.open_cause,
            opened_at=episode.opened_at,
            chain=chains[episode.id],
            # A hold released after its deadline moved: the one kept.
            due_on=episode.due_on_held if episode.due_on_held is not None else finding.due_on,
            paused=episode.finding_id in paused,
            paused_on=finding.paused_on,
            today=today,
            close_kind=episode.close_kind,
            resolution_context=episode.resolution_context,
            resolved_at=episode.resolved_at,
        )
        if decision is not None:
            rows.append(_row(episode.id, finding, decision, today))
    return _insert(session, rows) if rows else Tally(0, 0, 0)


# ---------------------------------------------------------------------------
# Open episodes: the hourly judging, a reopening, a deadline about to move
# ---------------------------------------------------------------------------


@dataclass
class JudgeSummary:
    missed: int = 0
    overdue_at_start: int = 0
    #: Candidates another transaction held, left for the next run.
    skipped_locked: int = 0
    #: Candidates the decision under the lock gave no row (a chain already
    #: missed, a pause that started in time, the state moved since they were
    #: read).
    not_written: int = 0
    batches: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "missed": self.missed,
            "overdue_at_start": self.overdue_at_start,
            "skipped_locked": self.skipped_locked,
            "not_written": self.not_written,
            "batches": self.batches,
        }


def pending_hold() -> ColumnElement[bool]:
    """Whether the finding is fixed is not known yet: a target holds a
    resolution for a person and no target shows the finding (``present``).
    A target where it is ``absent`` does not show it open."""
    held = exists(
        select(literal(1)).where(T.finding_id == F.id, T.state == TARGET_STATE_HELD).correlate(F)
    )
    shown = exists(
        select(literal(1)).where(T.finding_id == F.id, T.state == TARGET_STATE_PRESENT).correlate(F)
    )
    return and_(held, ~shown)


def _chain_due() -> ColumnElement[Any]:
    """The deadline of the episode's reversal chain, NULL without one: the
    SQL of :func:`_chains` (same links, same order), so the hourly
    candidates use the deadline the decision will. An earlier episode P is
    in the chain when every episode from P up to this one starts where
    this one is measured from, every one after P opened as a reversal, and
    none from P up to the one before this one is open or closed
    unrecorded, with no episode number missing between them."""
    P = aliased(E)  # noqa: N806 - a member of the chain
    B = aliased(E)  # noqa: N806 - an episode that would break it
    Q = aliased(O)  # noqa: N806 - the member's row
    between = and_(
        B.finding_id == E.finding_id,
        B.episode_no >= P.episode_no,
        B.episode_no <= E.episode_no,
    )
    breaks = exists(
        select(literal(1))
        .select_from(B)
        .where(
            between,
            or_(
                B.measured_from.is_distinct_from(E.measured_from),
                and_(B.episode_no > P.episode_no, B.open_cause.not_in(REVERSAL_CAUSES)),
                and_(
                    B.episode_no < E.episode_no,
                    or_(B.close_kind.is_(None), B.close_kind == EPISODE_CLOSED_UNRECORDED),
                ),
            ),
        )
        .correlate(E, P)
    )
    present = select(func.count()).select_from(B).where(between).correlate(E, P).scalar_subquery()
    deadline = func.coalesce(Q.due_on, P.due_on_held, P.due_on_at_close)
    return (
        select(deadline)
        .select_from(P)
        .outerjoin(Q, Q.episode_id == P.id)
        .where(
            P.finding_id == E.finding_id,
            P.episode_no < E.episode_no,
            deadline.is_not(None),
            ~breaks,
            present == E.episode_no - P.episode_no + 1,
        )
        .order_by(P.episode_no)
        .limit(1)
        .correlate(E)
        .scalar_subquery()
    )


def _due() -> ColumnElement[Any]:
    """The finding's deadline for this episode: the one kept while a held
    resolution was pending, else the finding's own."""
    return func.coalesce(E.due_on_held, F.due_on)


def _candidates(
    today: date,
    *,
    waiting: bool = False,
    leave_out: Sequence[tuple[uuid.UUID, str]] = (),
) -> Any:
    """Open episodes without a row whose finding is open, in a live project,
    and past the deadline the decision will use: the chain's, else the
    episode's (module docstring). Not waiting for a held resolution, unless
    ``waiting`` (then the column ``held`` says which are). ``leave_out``:
    ``(project_id, check_type)`` pairs whose deadlines this run did not
    refresh."""
    no_row = ~exists(select(literal(1)).where(O.episode_id == E.id).correlate(E))
    chain_due = case((E.open_cause.in_(REVERSAL_CAUSES), _chain_due()), else_=null())
    columns: list[Any] = [
        E.id,
        E.finding_id,
        E.episode_no,
        E.open_cause,
        E.measured_from,
        E.opened_at,
        F.project_id,
        Project.group_id,
        F.check_type,
        F.severity,
        _due().label("due_on"),
        F.sla_paused_on,
        pause_in_force(today).label("paused"),
    ]
    conditions: list[Any] = [
        E.recorded_at.is_(None),
        E.project_deleted_at.is_(None),
        no_row,
        open_condition(None),
        Project.archived_at.is_(None),
        func.coalesce(chain_due, _due()) < today,
    ]
    if waiting:
        columns.append(pending_hold().label("held"))
    else:
        conditions.append(~pending_hold())
    if leave_out:
        conditions.append(tuple_(F.project_id, F.check_type).not_in(list(leave_out)))
    return (
        select(*columns)
        .join(F, F.id == E.finding_id)
        .join(Project, Project.id == F.project_id)
        .where(*conditions)
    )


def _judge(session: Session, rows: Sequence[Any], today: date) -> Tally:
    chains = _chains(
        session,
        [(r.id, r.finding_id, r.episode_no, r.open_cause, r.measured_from) for r in rows],
    )
    written: list[dict[str, Any]] = []
    for r in rows:
        decision = decide(
            open_cause=r.open_cause,
            opened_at=r.opened_at,
            chain=chains[r.id],
            due_on=r.due_on,
            paused=bool(r.paused),
            paused_on=r.sla_paused_on,
            today=today,
        )
        if decision is not None:
            written.append(_row(r.id, r, decision, today))
    return _insert(session, written) if written else Tally(0, 0, 0)


def _lock(session: Session, candidates: Sequence[Any]) -> list[uuid.UUID]:
    """Lock the candidates' findings ``FOR UPDATE SKIP LOCKED``, then their
    projects ``FOR SHARE SKIP LOCKED``; returns the episodes both locks
    cover. Until the commit no writer moves those findings and no archive
    (so no group delete) moves those projects. Whether a project is still
    live is read once, by the candidate query run again under these locks."""
    finding_ids = sorted({row.finding_id for row in candidates})
    locked = set(
        session.execute(
            select(F.id)
            .where(F.id.in_(finding_ids))
            .order_by(F.id)
            .with_for_update(of=F, skip_locked=True)
        ).scalars()
    )
    project_ids = sorted({row.project_id for row in candidates if row.finding_id in locked})
    live = (
        set(
            session.execute(
                select(Project.id)
                .where(Project.id.in_(project_ids))
                .with_for_update(read=True, skip_locked=True)
            ).scalars()
        )
        if project_ids
        else set()
    )
    return [r.id for r in candidates if r.finding_id in locked and r.project_id in live]


def judge_deadlines(
    session: Session,
    *,
    today: date,
    batch_size: int = BATCH_SIZE,
    leave_out: Sequence[tuple[uuid.UUID, str]] = (),
) -> JudgeSummary:
    """Write ``missed`` for the open episodes whose deadline passed (module
    docstring). Nothing while the switch is off. ``leave_out``: the
    ``(project_id, check_type)`` pairs the refresh before it left busy or
    failed, whose deadlines may be stale. One transaction per batch:
    the findings are locked ``FOR UPDATE SKIP LOCKED``, then their projects
    ``FOR SHARE SKIP LOCKED`` and still live, and the candidates are read
    again under those locks before anything is decided."""
    summary = JudgeSummary()
    if not finding_history_enabled():
        return summary
    last: uuid.UUID | None = None
    while True:
        statement = _candidates(today, leave_out=leave_out).order_by(E.id).limit(batch_size)
        if last is not None:
            statement = statement.where(E.id > last)
        candidates = session.execute(statement).all()
        if not candidates:
            session.commit()
            return summary
        last = candidates[-1].id
        ids = _lock(session, candidates)
        summary.skipped_locked += len(candidates) - len(ids)
        # Read again under the locks: what was read before may have moved.
        fresh = (
            session.execute(_candidates(today, leave_out=leave_out).where(E.id.in_(ids))).all()
            if ids
            else []
        )
        tally = _judge(session, fresh, today)
        summary.missed += tally.missed
        summary.overdue_at_start += tally.overdue_at_start
        summary.not_written += len(ids) - tally.written
        session.commit()
        summary.batches += 1
        log.info("finding_deadlines.judge.batch", batch=summary.batches, missed=summary.missed)
        if len(candidates) < batch_size:
            return summary


def _add(total: Tally, tally: Tally) -> Tally:
    return Tally(*(a + b for a, b in zip(total, tally, strict=True)))


def _lock_findings(session: Session, finding_ids: Sequence[uuid.UUID]) -> None:
    session.execute(
        select(F.id).where(F.id.in_(list(finding_ids))).order_by(F.id).with_for_update(of=F)
    ).all()


def judge_findings(
    session: Session, finding_ids: Sequence[uuid.UUID], *, today: date | None = None
) -> Tally:
    """Judge the open episodes of these findings now, in the caller's
    transaction, by the rules of the hourly judging: a reopening whose chain
    is already past its deadline. Locks the findings ``FOR UPDATE`` in id
    order (the caller's own write takes the same locks); does not commit.
    ``today`` None reads the database's day."""
    if not finding_ids or not finding_history_enabled():
        return Tally(0, 0, 0)
    if today is None:
        today = _utc_day(session.execute(select(func.now())).scalar_one())
    total = Tally(0, 0, 0)
    for batch in _chunks(sorted(set(finding_ids))):
        _lock_findings(session, batch)
        rows = session.execute(_candidates(today).where(E.finding_id.in_(list(batch)))).all()
        total = _add(total, _judge(session, rows, today))
    return total


def judge_before_move(session: Session, finding_ids: Sequence[uuid.UUID], *, today: date) -> Tally:
    """Decide the passed deadlines of these findings before
    :func:`services.security_finding_sla.refresh_pair` moves them, in its
    transaction, on the deadline still in force. A finding waiting for a
    held resolution cannot be judged yet: its open episode keeps that
    deadline instead (``due_on_held``, only the first time), and the
    dismissal or release of the hold is judged on it. Locks the findings
    ``FOR UPDATE`` in id order; does not commit. An error here fails the
    refresh: a deadline whose miss cannot be recorded must not move."""
    if not finding_ids or not finding_history_enabled():
        return Tally(0, 0, 0)
    total = Tally(0, 0, 0)
    for batch in _chunks(sorted(set(finding_ids))):
        _lock_findings(session, batch)
        rows = session.execute(
            _candidates(today, waiting=True).where(E.finding_id.in_(list(batch)))
        ).all()
        total = _add(total, _judge(session, [r for r in rows if not r.held], today))
        _keep_held(session, [r for r in rows if r.held], today)
    return total


def _keep_held(session: Session, rows: Sequence[Any], today: date) -> int:
    """Keep the passed deadline on the open episode of each waiting
    finding, unless one is kept already (written once)."""
    chains = _chains(
        session,
        [(r.id, r.finding_id, r.episode_no, r.open_cause, r.measured_from) for r in rows],
    )
    by_due: dict[date, list[uuid.UUID]] = {}
    for r in rows:
        decision = decide(
            open_cause=r.open_cause,
            opened_at=r.opened_at,
            chain=chains[r.id],
            due_on=r.due_on,
            paused=bool(r.paused),
            paused_on=r.sla_paused_on,
            today=today,
        )
        if decision is not None and decision.due_on is not None:
            by_due.setdefault(decision.due_on, []).append(r.id)
    kept = 0
    for due, ids in sorted(by_due.items()):
        kept += len(
            session.execute(
                update(E)
                .where(E.id.in_(ids), E.recorded_at.is_(None), E.due_on_held.is_(None))
                .values(due_on_held=due)
                .returning(E.id)
                .execution_options(synchronize_session=False)
            ).all()
        )
    return kept


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------


def superseded() -> ColumnElement[bool]:
    """A row other than ``missed`` of an episode a reopening continued (the
    next episode of the finding opened as a reversal from the same start,
    :func:`continues`): the chain is judged again on a later episode, so
    this row is left out (module docstring). Correlated with the outcome
    row."""
    P = aliased(E)  # noqa: N806 - the episode of the row
    N = aliased(E)  # noqa: N806 - the episode after it
    return and_(
        O.outcome != DEADLINE_MISSED,
        exists(
            select(literal(1))
            .select_from(P)
            .join(N, and_(N.finding_id == P.finding_id, N.episode_no == P.episode_no + 1))
            .where(
                P.id == O.episode_id,
                P.close_kind != EPISODE_CLOSED_UNRECORDED,
                N.open_cause.in_(REVERSAL_CAUSES),
                N.measured_from.is_not_distinct_from(P.measured_from),
            )
            .correlate(O)
        ),
    )


def counted_in_ratio() -> ColumnElement[bool]:
    """The rows the SLA compliance ratio ``met / (met + missed)`` counts
    (D5-8): ``met`` and ``missed``, not ``overdue_at_start``, not
    :func:`superseded`."""
    return and_(
        O.outcome.in_((DEADLINE_MET, DEADLINE_MISSED)),
        O.overdue_at_start.is_(False),
        ~superseded(),
    )


__all__ = [
    "BATCH_SIZE",
    "JUDGED_CLOSE_KINDS",
    "LATE_START_CAUSES",
    "REVERSAL_CAUSES",
    "Chain",
    "ClosedEpisode",
    "Decision",
    "FindingState",
    "JudgeSummary",
    "Tally",
    "continues",
    "counted_in_ratio",
    "decide",
    "judge_deadlines",
    "judge_before_move",
    "judge_findings",
    "pending_hold",
    "record_close_outcomes",
    "superseded",
]
