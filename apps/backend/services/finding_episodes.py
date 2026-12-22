# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The finding episode record (stage 5, unit 5-01a). Sync SQLAlchemy; an
async caller passes :func:`record_episodes` to ``AsyncSession.run_sync``.

An episode is one stretch of time a finding was open, as the SLA counts open
(:func:`services.security_finding_sla.is_open`): ``new``, ``analyzing`` and
``exploitable`` on every gate, and on the package gates also ``suppressed``
while the finding has no resolution time. A finding's status and
``resolved_at`` are written by three functions, and each of them calls
:func:`record_episodes` in the same function and the same transaction, after
its write:

* :func:`services.security_finding_ingest.write_finding_transitions`: every
  automatic transition (a SARIF upload's judgment, a secret run, the first
  state calculation, a baseline source switch, a released hold, the portal's
  own scan judgment and its rematch);
* :func:`services.security_finding_write_service.write_transitions`: a
  person's status change outside the package gates (direct, bulk, approval);
* :meth:`services.sca_verdict.LockedPair._write_findings`: a person's
  verdict on a package finding, where it moves the lifecycle.

``tests/unit/test_finding_episode_write_sites.py`` fails when a function
writes ``status`` or ``resolved_at`` of ``security_findings`` without calling
it.

What the caller says and what this module reads. The caller passes one
:class:`EpisodeEvent` per finding it wrote: whether the finding was open
before the write (it read the row under its lock), who made the change, when,
and for a scan opening why. The state after the write is read here, from the
row the caller just wrote. So the record follows what the finding layer
holds, not what a caller meant to write:

* open before, not open now: the open episode closes. A scan's close is
  ``fixed_by_scan``, or ``closed_by_config`` when a baseline source switch
  made it (``by_config``); a person's ``fixed`` is ``fixed_by_person``; any
  other person's close is ``closed_by_person``. ``resolved_at`` is the
  finding's (a released hold keeps its run's time), or the event time when
  the finding has none (a person's close); ``recorded_at`` is now.
* not open before, open now: an episode opens. A reversal takes back the
  newest close when that close is a person's or a switch's
  (:data:`~models.security_finding_vocab.EPISODE_REVERSIBLE_CLOSE_KINDS`)
  and not taken back yet, whoever reopens it: a person, or a scan that still
  shows a finding a person called ``fixed`` (D, review of 5-01a). The closed
  episode gets ``reversed_at`` and the new one carries its ``measured_from``
  on, so a false resolution cannot shorten the time to remediate; the cause
  is ``reversed_by_config`` after a switch's close, else
  ``reversed_by_person``. Any other opening is the scan's cause
  (``first_detected`` or ``recurred``), and a person reopening a scan's
  ``fixed`` carries the start on as well.
* anything else (open to open, closed to closed, a person-closed finding a
  scan stops or starts showing again): nothing.

An opening never starts before the previous episode's ``resolved_at``: a run
received before a person's ``fixed`` and judged after it opens at that
``fixed``, not at its receipt. The previous episode is read here, after the
caller's write took the finding's row lock, so a concurrent close has
committed or waits.

An episode the record finds open for a finding that is not open (the record
was off when it closed, or the finding is gone) is closed as
``closed_unrecorded`` before anything else happens to that finding: inline
when the finding opens again, and by the hourly seeding for the rest. Time to
remediate leaves such a close out, as it does ``closed_by_person`` and
``closed_by_config`` (D5-5,
:data:`~models.security_finding_vocab.EPISODE_MTTR_CLOSE_KINDS`).

Where the time is measured from (plan section 4): a package finding from its
``sla_started_at`` only, and without one no episode opens (a row a pull
request scan alone saw is not a first detection); any other gate from
``sla_started_at``, else ``first_detected_at``. A recurrence from the
recurrence. Paused SLA days are counted within the episode only.

A close also decides the episode's deadline outcome in the same transaction
(:func:`services.finding_deadlines.record_close_outcomes`, unit 5-01b).

While ``FINDING_HISTORY_ENABLED`` is off :func:`record_episodes` returns
before any statement, and :func:`seed_open_findings` does nothing. The
group delete's :func:`mark_projects_deleted` and the retention prune run
whatever the switch says, so rows recorded while it was on stay correct
after it is turned off (the decision 5-02 took for its snapshots); with the
record never turned on there are no rows and they change nothing.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal, NamedTuple

import structlog
from sqlalchemy import (
    Date,
    Integer,
    String,
    Table,
    and_,
    cast,
    column,
    delete,
    exists,
    func,
    literal,
    or_,
    select,
)
from sqlalchemy import update as sql_update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, aliased

from core.config import finding_history_enabled, finding_history_retention_days
from models import Project, SecurityFinding
from models.security_finding_episode import SecurityFindingEpisode
from models.security_finding_vocab import (
    EPISODE_CLOSED_BY_CONFIG,
    EPISODE_CLOSED_BY_PERSON,
    EPISODE_CLOSED_UNRECORDED,
    EPISODE_FIRST_DETECTED,
    EPISODE_FIXED_BY_PERSON,
    EPISODE_FIXED_BY_SCAN,
    EPISODE_RECURRED,
    EPISODE_REVERSED_BY_CONFIG,
    EPISODE_REVERSED_BY_PERSON,
    EPISODE_REVERSIBLE_CLOSE_KINDS,
    EPISODE_SEEDED,
    PACKAGE_CHECK_TYPES,
    RESOLVED_STATUS,
)
from services.finding_deadlines import (
    REVERSAL_CAUSES,
    ClosedEpisode,
    FindingState,
    judge_findings,
    record_close_outcomes,
)
from services.security_finding_sla import is_open, open_condition, pause_in_force, policy_due_on

log = structlog.get_logger("finding_episodes")

F = SecurityFinding
E = SecurityFindingEpisode

#: Rows per statement.
BATCH_SIZE = 1000

SOURCE_SCAN: Literal["scan"] = "scan"
SOURCE_PERSON: Literal["person"] = "person"
Source = Literal["scan", "person"]

#: The causes a scan may give an opening.
SCAN_OPEN_CAUSES: tuple[str, ...] = (EPISODE_FIRST_DETECTED, EPISODE_RECURRED)


@dataclass(frozen=True)
class EpisodeEvent:
    """One finding a caller wrote (module docstring)."""

    finding_id: uuid.UUID
    #: :func:`services.security_finding_sla.is_open` of the row as the caller
    #: read it under its lock, before the write.
    was_open: bool
    source: Source
    #: When it happened: the receipt of the run that showed or resolved the
    #: finding, or the time of a person's change.
    at: datetime
    #: Why a scan opened it (:data:`SCAN_OPEN_CAUSES`); read only when it
    #: opens. A person's opening is always a reversal.
    cause: str | None = None
    #: A rematch of a scan already judged opened it.
    opened_by_rematch: bool = False
    #: A baseline source switch made the change, not what a scan observed:
    #: its close is ``closed_by_config`` (left out of time to remediate).
    by_config: bool = False

    def __post_init__(self) -> None:
        if self.source == SOURCE_SCAN and self.cause not in (None, *SCAN_OPEN_CAUSES):
            raise ValueError(f"a scan cannot open an episode as {self.cause!r}")
        if self.source == SOURCE_PERSON and self.cause is not None:
            raise ValueError("a person's opening is a reversal; it takes no cause")
        if self.source == SOURCE_PERSON and self.by_config:
            raise ValueError("only a scan's judgment follows a baseline source switch")


@dataclass
class EpisodeResult:
    opened: int = 0
    closed: int = 0
    reversed: int = 0
    #: Open episodes of findings that were not open, closed ``closed_unrecorded``.
    unrecorded: int = 0
    #: Deadline outcomes written for the closes (unit 5-01b).
    outcomes: int = 0

    def __iadd__(self, other: EpisodeResult) -> EpisodeResult:
        self.opened += other.opened
        self.closed += other.closed
        self.reversed += other.reversed
        self.unrecorded += other.unrecorded
        self.outcomes += other.outcomes
        return self


@dataclass(frozen=True)
class _After:
    """What the finding holds after the caller's write."""

    id: uuid.UUID
    project_id: uuid.UUID
    group_id: uuid.UUID
    check_type: str
    status: str | None
    resolved_at: datetime | None
    resolution_context: str | None
    severity: str
    sla_started_at: datetime | None
    first_detected_at: datetime | None
    reopened_count: int
    sla_paused_days: int
    sla_paused_on: date | None
    sla_paused_until: date | None
    #: The remediation deadline (``security_findings.due_on``), unit 5-01b.
    due_on: date | None = None
    archived: bool = False

    def state(self) -> FindingState:
        """What the deadline outcome decides by (:mod:`services.finding_deadlines`)."""
        return FindingState(
            project_id=self.project_id,
            group_id=self.group_id,
            check_type=self.check_type,
            severity=self.severity,
            due_on=self.due_on,
            paused_on=self.sla_paused_on,
            archived=self.archived,
        )


def _chunks(items: Sequence[Any]) -> Iterable[Sequence[Any]]:
    for start in range(0, len(items), BATCH_SIZE):
        yield items[start : start + BATCH_SIZE]


def _utc_day(at: datetime) -> date:
    return at.astimezone(UTC).date()


def paused_days_through(after: _After, day: date) -> int:
    """The finding's paused SLA days up to ``day``: the ended pauses, and the
    days of the pause running now, never past its exception's last day (the
    rule of :func:`services.security_finding_sla.refresh_pair`)."""
    total = after.sla_paused_days
    if after.sla_paused_on is not None:
        end = day
        if after.sla_paused_until is not None:
            end = min(end, after.sla_paused_until + timedelta(days=1))
        total += max((end - after.sla_paused_on).days, 0)
    return total


def measure_start(after: _After) -> datetime | None:
    """Where a first episode's time starts; None: no episode opens for a
    package finding (module docstring)."""
    if after.check_type in PACKAGE_CHECK_TYPES:
        return after.sla_started_at
    return after.sla_started_at or after.first_detected_at


def _load_after(session: Session, finding_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, _After]:
    found: dict[uuid.UUID, _After] = {}
    for batch in _chunks(sorted(set(finding_ids))):
        rows = session.execute(
            select(
                F.id,
                F.project_id,
                Project.group_id,
                F.check_type,
                F.status,
                F.resolved_at,
                F.resolution_context,
                F.severity,
                F.sla_started_at,
                F.first_detected_at,
                F.reopened_count,
                F.sla_paused_days,
                F.sla_paused_on,
                F.sla_paused_until,
                F.due_on,
                Project.archived_at.is_not(None),
            )
            .join(Project, Project.id == F.project_id)
            .where(F.id.in_(list(batch)))
        ).all()
        for row in rows:
            found[row[0]] = _After(*row)
    return found


class _Previous(NamedTuple):
    """A finding's newest episode."""

    finding_id: uuid.UUID
    id: uuid.UUID
    episode_no: int
    opened_at: datetime
    recorded_at: datetime | None
    resolved_at: datetime | None
    close_kind: str | None
    reversed_at: datetime | None
    measured_from: datetime | None


def _latest(session: Session, finding_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, _Previous]:
    """The newest episode of each finding."""
    found: dict[uuid.UUID, _Previous] = {}
    for batch in _chunks(sorted(set(finding_ids))):
        rows = session.execute(
            select(
                E.finding_id,
                E.id,
                E.episode_no,
                E.opened_at,
                E.recorded_at,
                E.resolved_at,
                E.close_kind,
                E.reversed_at,
                E.measured_from,
            )
            .where(E.finding_id.in_(list(batch)))
            .order_by(E.finding_id, E.episode_no.desc())
            .distinct(E.finding_id)
        ).all()
        for row in rows:
            found[row.finding_id] = _Previous(*row)
    return found


def _close_kind(event: EpisodeEvent, after: _After) -> str:
    if event.source == SOURCE_SCAN:
        return EPISODE_CLOSED_BY_CONFIG if event.by_config else EPISODE_FIXED_BY_SCAN
    return EPISODE_FIXED_BY_PERSON if after.status == RESOLVED_STATUS else EPISODE_CLOSED_BY_PERSON


def _due_at_switch_close(
    session: Session, closing: Sequence[tuple[EpisodeEvent, _After]]
) -> dict[uuid.UUID, date | None]:
    """The deadline in force when a baseline source switch closes each
    finding (unit 5-01b): its ``due_on``, or when a secondary source cleared
    it, the deadline the policy gives it (:func:`policy_due_on`). None while
    an exception pauses it, unless the pause started after that deadline: a
    pause that starts late does not take a deadline back. One statement per
    check type."""
    switch = [
        after for event, after in closing if _close_kind(event, after) == EPISODE_CLOSED_BY_CONFIG
    ]
    found: dict[uuid.UUID, date | None] = {a.id: a.due_on for a in switch}
    asking: dict[str, list[uuid.UUID]] = {}
    for after in switch:
        if after.due_on is None:
            asking.setdefault(after.check_type, []).append(after.id)
    if not asking:
        return found
    today = _utc_day(session.execute(select(func.now())).scalar_one())
    started = func.coalesce(F.sla_paused_on, literal(today, Date))
    for check_type, ids in sorted(asking.items()):
        due = policy_due_on(check_type)
        for batch in _chunks(sorted(ids)):
            for row in session.execute(
                select(F.id, due).where(
                    F.id.in_(list(batch)), or_(~pause_in_force(today), started > due)
                )
            ).all():
                found[row[0]] = row[1]
    return found


def _close(session: Session, closing: Sequence[tuple[EpisodeEvent, _After]]) -> list[ClosedEpisode]:
    """Close the open episode of each finding, in one ``UPDATE ... FROM
    (VALUES ...)`` per batch; returns the closed episodes. A finding with no
    open episode (it opened before the record started and was not seeded
    yet) has nothing to close."""
    table: Table = E.__table__  # type: ignore[assignment]
    c = table.c
    closed: list[ClosedEpisode] = []
    kept_due = _due_at_switch_close(session, closing)
    for batch in _chunks(list(closing)):
        rows = []
        for event, after in batch:
            resolved_at = after.resolved_at or event.at
            kind = _close_kind(event, after)
            rows.append(
                (
                    after.id,
                    after.group_id,
                    resolved_at,
                    kind,
                    after.resolution_context,
                    after.severity,
                    paused_days_through(after, _utc_day(resolved_at)),
                    # Unit 5-01b: a switch back judges the reopening on it.
                    kept_due.get(after.id) if kind == EPISODE_CLOSED_BY_CONFIG else None,
                )
            )
        data = sql_values(
            column("finding_id", PG_UUID(as_uuid=True)),
            column("group_id", PG_UUID(as_uuid=True)),
            column("resolved_at", c.resolved_at.type),
            column("close_kind", String(24)),
            column("resolution_context", String(32)),
            column("severity", String(16)),
            column("paused_total", Integer),
            column("due_on_at_close", Date),
            name="closing",
        ).data(rows)
        v = data.c
        statement = (
            sql_update(table)
            .where(c.finding_id == v.finding_id, c.recorded_at.is_(None))
            .values(
                group_id=v.group_id,
                # Never before the opening (ck_..._resolved_after_open).
                resolved_at=func.greatest(cast(v.resolved_at, c.resolved_at.type), c.opened_at),
                recorded_at=func.now(),
                close_kind=cast(v.close_kind, String(24)),
                resolution_context=cast(v.resolution_context, String(32)),
                severity_at_close=cast(v.severity, c.severity_at_close.type),
                paused_days=func.greatest(cast(v.paused_total, Integer) - c.paused_days_at_open, 0),
                due_on_at_close=cast(v.due_on_at_close, Date),
            )
            .returning(
                c.id,
                c.finding_id,
                c.episode_no,
                c.opened_at,
                c.open_cause,
                c.measured_from,
                c.close_kind,
                c.resolution_context,
                c.resolved_at,
                c.due_on_held,
            )
        )
        closed.extend(ClosedEpisode(*row) for row in session.execute(statement).all())
    return closed


def _reversible(previous: _Previous | None) -> bool:
    """The newest episode is a close a reopening takes back (module
    docstring)."""
    return (
        previous is not None
        and previous.recorded_at is not None
        and previous.reversed_at is None
        and previous.close_kind in EPISODE_REVERSIBLE_CLOSE_KINDS
    )


def _close_unrecorded(
    session: Session, stale: Sequence[tuple[uuid.UUID, datetime, str | None]]
) -> int:
    """Close open episodes of findings that are not open, as
    ``closed_unrecorded`` at the given time (id, time, severity). Only an
    episode still open is changed."""
    table: Table = E.__table__  # type: ignore[assignment]
    c = table.c
    closed = 0
    for batch in _chunks(list(stale)):
        data = sql_values(
            column("id", PG_UUID(as_uuid=True)),
            column("at", c.resolved_at.type),
            column("severity", String(16)),
            name="unrecorded",
        ).data(list(batch))
        v = data.c
        closed += len(
            session.execute(
                sql_update(table)
                .where(c.id == v.id, c.recorded_at.is_(None))
                .values(
                    resolved_at=func.greatest(cast(v.at, c.resolved_at.type), c.opened_at),
                    recorded_at=func.now(),
                    close_kind=EPISODE_CLOSED_UNRECORDED,
                    severity_at_close=cast(v.severity, c.severity_at_close.type),
                    paused_days=0,
                )
                .returning(c.id)
            ).all()
        )
    return closed


def _open(
    session: Session, opening: Sequence[tuple[EpisodeEvent, _After]]
) -> tuple[int, int, int, list[uuid.UUID]]:
    """Open an episode for each finding; returns (opened, reversed,
    unrecorded, the findings reopened by a reversal)."""
    latest = _latest(session, [after.id for _, after in opening])
    inserts: list[dict[str, Any]] = []
    reversals: list[tuple[uuid.UUID, datetime]] = []
    stale: list[tuple[uuid.UUID, datetime, str | None]] = []
    for event, after in opening:
        start = measure_start(after)
        package = after.check_type in PACKAGE_CHECK_TYPES
        if package and after.sla_started_at is None:
            continue
        previous = latest.get(after.id)
        opened_at = event.at
        if previous is not None and previous.recorded_at is None:
            # The record says open, the finding was not: its close happened
            # while the record was off. Close it unrecorded, then open anew.
            opened_at = max(opened_at, previous.opened_at)
            stale.append((previous.id, opened_at, after.severity))
            previous = previous._replace(
                recorded_at=opened_at,
                resolved_at=opened_at,
                close_kind=EPISODE_CLOSED_UNRECORDED,
            )
        if previous is not None and previous.resolved_at is not None:
            # Never before the close it follows (a run received before a
            # person's fixed and judged after it).
            opened_at = max(opened_at, previous.resolved_at)
        if previous is not None and _reversible(previous):
            reversals.append((previous.id, opened_at))
            measured_from = previous.measured_from
            cause = (
                EPISODE_REVERSED_BY_CONFIG
                if previous.close_kind == EPISODE_CLOSED_BY_CONFIG and event.source == SOURCE_SCAN
                else EPISODE_REVERSED_BY_PERSON
            )
        elif event.source == SOURCE_PERSON:
            cause = EPISODE_REVERSED_BY_PERSON
            if previous is None:
                # Its earlier episodes are older than the record: the start
                # is known only if it never came back before.
                measured_from = start if after.reopened_count == 0 else None
            elif previous.close_kind == EPISODE_CLOSED_UNRECORDED:
                measured_from = None
            else:
                measured_from = previous.measured_from
        else:
            cause = event.cause or (EPISODE_RECURRED if previous else EPISODE_FIRST_DETECTED)
            measured_from = (start or opened_at) if cause == EPISODE_FIRST_DETECTED else opened_at
        inserts.append(
            {
                "finding_id": after.id,
                "project_id": after.project_id,
                "group_id": after.group_id,
                "check_type": after.check_type,
                "episode_no": (previous.episode_no + 1) if previous is not None else 1,
                "opened_at": opened_at,
                "open_cause": cause,
                "opened_by_rematch": event.opened_by_rematch,
                "measured_from": measured_from,
                "paused_days_at_open": paused_days_through(after, _utc_day(opened_at)),
            }
        )
    unrecorded = _close_unrecorded(session, stale) if stale else 0
    reversed_count = _reverse(session, reversals)
    opened = _insert(session, inserts)
    reopened = [row["finding_id"] for row in inserts if row["open_cause"] in REVERSAL_CAUSES]
    return opened, reversed_count, unrecorded, reopened


def _reverse(session: Session, reversals: Sequence[tuple[uuid.UUID, datetime]]) -> int:
    reversed_count = 0
    for batch in _chunks(list(reversals)):
        data = sql_values(
            column("id", PG_UUID(as_uuid=True)),
            column("at", E.__table__.c.reversed_at.type),
            name="reversing",
        ).data(list(batch))
        reversed_count += len(
            session.execute(
                sql_update(E)
                .where(E.id == data.c.id, E.reversed_at.is_(None), E.recorded_at.is_not(None))
                .values(reversed_at=cast(data.c.at, E.__table__.c.reversed_at.type))
                .returning(E.id)
                .execution_options(synchronize_session=False)
            ).all()
        )
    return reversed_count


def _insert(session: Session, rows: Sequence[dict[str, Any]]) -> int:
    opened = 0
    for chunk in _chunks(list(rows)):
        opened += len(
            session.execute(
                pg_insert(E).values(list(chunk)).on_conflict_do_nothing().returning(E.id)
            ).all()
        )
    return opened


def record_episodes(session: Session, events: Sequence[EpisodeEvent]) -> EpisodeResult:
    """Open and close episodes for findings the caller just wrote, in the
    caller's transaction (module docstring). Nothing at all while
    ``FINDING_HISTORY_ENABLED`` is off. The caller holds the findings' row
    locks (its own write took them), so no other writer moves them before
    the commit."""
    result = EpisodeResult()
    if not events or not finding_history_enabled():
        return result
    by_id: dict[uuid.UUID, EpisodeEvent] = {}
    for event in events:
        by_id[event.finding_id] = event
    after = _load_after(session, list(by_id))
    closing: list[tuple[EpisodeEvent, _After]] = []
    opening: list[tuple[EpisodeEvent, _After]] = []
    for finding_id in sorted(by_id):
        event = by_id[finding_id]
        row = after.get(finding_id)
        if row is None:
            continue
        open_now = is_open(row.check_type, row.status, row.resolved_at)
        if event.was_open and not open_now:
            closing.append((event, row))
        elif not event.was_open and open_now:
            opening.append((event, row))
    if closing:
        closed = _close(session, closing)
        result.closed = len(closed)
        # Unit 5-01b: the deadline outcome of what closed, in this transaction.
        result.outcomes = record_close_outcomes(
            session, closed, {row.id: row.state() for _, row in closing}
        ).written
    if opening:
        opened, result.reversed, result.unrecorded, reopened = _open(session, opening)
        result.opened = opened
        # Unit 5-01b: a reopening whose chain is already past its deadline is
        # missed on the day it reopens, not at the next hourly run.
        result.outcomes += judge_findings(session, reopened).written
    return result


# ---------------------------------------------------------------------------
# Seeding: findings open when the record starts
# ---------------------------------------------------------------------------


@dataclass
class SeedSummary:
    seeded: int = 0
    reversed: int = 0
    unrecorded: int = 0
    skipped_locked: int = 0
    batches: int = 0
    nothing_to_do: bool = False

    def as_dict(self) -> dict[str, int | bool]:
        return {
            "seeded": self.seeded,
            "reversed": self.reversed,
            "unrecorded": self.unrecorded,
            "skipped_locked": self.skipped_locked,
            "batches": self.batches,
            "nothing_to_do": self.nothing_to_do,
        }


def _finding_open() -> Any:
    """The finding of the correlated episode exists and is open."""
    return select(F.id).where(F.id == E.finding_id, open_condition(None)).correlate(E).exists()


def _stale_episodes() -> Any:
    """Open episodes of a live record whose finding is gone or not open."""
    return select(E.id, E.finding_id).where(
        E.recorded_at.is_(None), E.project_deleted_at.is_(None), ~_finding_open()
    )


def _reconcile(session: Session, summary: SeedSummary, batch_size: int) -> None:
    """Close as ``closed_unrecorded``, at now, each open episode whose finding
    is no longer open or no longer exists (module docstring). The finding row
    is locked first, as every writer does, then the episode row, both ``SKIP
    LOCKED``; the close re-reads the finding's state under those locks."""
    last: uuid.UUID | None = None
    while True:
        statement = _stale_episodes().order_by(E.id).limit(batch_size)
        if last is not None:
            statement = statement.where(E.id > last)
        candidates = session.execute(statement).all()
        if not candidates:
            session.commit()
            return
        last = candidates[-1].id
        finding_ids = sorted({row.finding_id for row in candidates})
        locked_findings = set(
            session.execute(
                select(F.id).where(F.id.in_(finding_ids)).with_for_update(of=F, skip_locked=True)
            ).scalars()
        )
        present = set(session.execute(select(F.id).where(F.id.in_(finding_ids))).scalars())
        # A finding another transaction holds is left for the next run.
        usable = [
            row.id
            for row in candidates
            if row.finding_id in locked_findings or row.finding_id not in present
        ]
        locked = list(
            session.execute(
                select(E.id)
                .where(E.id.in_(usable), E.recorded_at.is_(None))
                .with_for_update(of=E, skip_locked=True)
            ).scalars()
        )
        summary.skipped_locked += len(candidates) - len(locked)
        if locked:
            severity = select(F.severity).where(F.id == E.finding_id).correlate(E).scalar_subquery()
            summary.unrecorded += len(
                session.execute(
                    sql_update(E)
                    .where(E.id.in_(locked), E.recorded_at.is_(None), ~_finding_open())
                    .values(
                        resolved_at=func.greatest(func.now(), E.opened_at),
                        recorded_at=func.now(),
                        close_kind=EPISODE_CLOSED_UNRECORDED,
                        severity_at_close=severity,
                        paused_days=0,
                    )
                    .returning(E.id)
                    .execution_options(synchronize_session=False)
                ).all()
            )
        session.commit()
        if len(candidates) < batch_size:
            return


def _eligible_open_findings() -> Any:
    package_start = and_(F.check_type.in_(PACKAGE_CHECK_TYPES), F.sla_started_at.is_not(None))
    other = ~F.check_type.in_(PACKAGE_CHECK_TYPES)
    return and_(open_condition(None), or_(package_start, other))


def _nothing_to_seed(session: Session) -> bool:
    """No work of either kind is left: no open episode the reconciliation
    would close (one it skipped as locked counts as work) and no seeding
    candidate. One statement, each kind its own ``EXISTS``, so neither kind
    can stand in for the other and no write between two reads can match
    them up. Each ``EXISTS`` stops at its first row."""
    work = select(
        or_(
            _stale_episodes().exists(),
            _seed_candidates().exists(),
        )
    )
    return not session.execute(work).scalar_one()


def _seed_candidates() -> Any:
    """Open findings of live projects with no open episode."""
    no_open_episode = ~(
        select(E.id).where(E.finding_id == F.id, E.recorded_at.is_(None)).correlate(F).exists()
    )
    return (
        select(F.id)
        .join(Project, Project.id == F.project_id)
        .where(_eligible_open_findings(), Project.archived_at.is_(None), no_open_episode)
    )


def seed_open_findings(session: Session, *, batch_size: int = BATCH_SIZE) -> SeedSummary:
    """Bring the record in line with the findings, idempotently. Nothing while
    the switch is off.

    First the reconciliation (:func:`_reconcile`). Then, unless nothing is
    left to do (:func:`_nothing_to_seed`), an episode for
    every open finding of a live project that has none: the findings open
    when the record started, or that opened while it was off. Such an episode
    opens now, or at its previous episode's close if that is later (a close
    committed after this transaction began, read under the finding's lock),
    so no episode starts before the one it follows ends:

    * a finding with no episode yet is ``seeded``, measured from its start
      when it never came back (``reopened_count`` 0), else from nowhere
      (NULL, left out of time to remediate);
    * a finding whose newest episode is a close a reopening takes back (a
      person's or a switch's, not reversed) is a reversal, as when a writer
      reopens it: that episode gets ``reversed_at`` and the new one carries
      its ``measured_from`` on;
    * any other finding with earlier episodes is ``seeded`` from nowhere: it
      came back while the record was off, and its start is not known.

    A resolved finding gets nothing. One transaction per batch. Each batch
    locks its finding rows ``FOR UPDATE SKIP LOCKED`` and then their projects
    ``FOR SHARE SKIP LOCKED``, and inserts only for a project still not
    archived under that lock: an archive (and so a group delete, which
    removes only archived projects) waits for the commit, or is seen."""
    summary = SeedSummary()
    if not finding_history_enabled():
        return summary
    _reconcile(session, summary, batch_size)
    if _nothing_to_seed(session):
        session.commit()
        summary.nothing_to_do = True
        return summary
    last: uuid.UUID | None = None
    while True:
        statement = _seed_candidates().order_by(F.id).limit(batch_size)
        if last is not None:
            statement = statement.where(F.id > last)
        candidates = list(session.execute(statement).scalars())
        if not candidates:
            session.commit()
            return summary
        last = candidates[-1]
        locked = list(
            session.execute(
                select(F.id)
                .where(F.id.in_(candidates), open_condition(None))
                .with_for_update(of=F, skip_locked=True)
            ).scalars()
        )
        after = _load_after(session, locked) if locked else {}
        project_ids = sorted({row.project_id for row in after.values()})
        live = (
            set(
                session.execute(
                    select(Project.id)
                    .where(Project.id.in_(project_ids), Project.archived_at.is_(None))
                    .with_for_update(read=True, skip_locked=True)
                ).scalars()
            )
            if project_ids
            else set()
        )
        rows_after = [after[i] for i in sorted(after) if after[i].project_id in live]
        summary.skipped_locked += len(candidates) - len(rows_after)
        if rows_after:
            _seed_batch(session, rows_after, summary)
        session.commit()
        summary.batches += 1
        log.info("finding_episodes.seed.batch", seeded=summary.seeded, batch=summary.batches)
        if len(candidates) < batch_size:
            return summary


def _seed_batch(session: Session, rows_after: Sequence[_After], summary: SeedSummary) -> None:
    now = session.execute(select(func.now())).scalar_one()
    latest = _latest(session, [row.id for row in rows_after])
    inserts: list[dict[str, Any]] = []
    reversals: list[tuple[uuid.UUID, datetime]] = []
    for row in rows_after:
        previous = latest.get(row.id)
        if previous is not None and previous.recorded_at is None:
            continue  # it has its open episode after all
        cause = EPISODE_SEEDED
        opened_at = now
        if previous is not None and previous.resolved_at is not None:
            opened_at = max(now, previous.resolved_at)
        if previous is None:
            measured_from = measure_start(row) if row.reopened_count == 0 else None
        elif _reversible(previous):
            reversals.append((previous.id, opened_at))
            measured_from = previous.measured_from
            cause = (
                EPISODE_REVERSED_BY_CONFIG
                if previous.close_kind == EPISODE_CLOSED_BY_CONFIG
                else EPISODE_REVERSED_BY_PERSON
            )
        else:
            measured_from = None
        inserts.append(
            {
                "finding_id": row.id,
                "project_id": row.project_id,
                "group_id": row.group_id,
                "check_type": row.check_type,
                "episode_no": (previous.episode_no + 1) if previous is not None else 1,
                "opened_at": opened_at,
                "open_cause": cause,
                "opened_by_rematch": False,
                "measured_from": measured_from,
                "paused_days_at_open": paused_days_through(row, _utc_day(opened_at)),
            }
        )
    summary.reversed += _reverse(session, reversals)
    summary.seeded += _insert(session, inserts)


# ---------------------------------------------------------------------------
# Deleted projects and retention
# ---------------------------------------------------------------------------


def mark_projects_deleted(session: Session, project_ids: Sequence[uuid.UUID]) -> int:
    """Stamp the episodes of projects a group delete removes, in the delete's
    transaction. The rows stay (plan section 4); returns how many were
    stamped."""
    ids = sorted(set(project_ids))
    if not ids:
        return 0
    marked = 0
    for batch in _chunks(ids):
        marked += len(
            session.execute(
                sql_update(E)
                .where(E.project_id.in_(list(batch)), E.project_deleted_at.is_(None))
                .values(project_deleted_at=func.now())
                .returning(E.id)
                .execution_options(synchronize_session=False)
            ).all()
        )
    return marked


def _past(episode: Any, cutoff: datetime) -> Any:
    """Never NULL, so its negation holds for an open episode too."""
    return or_(
        and_(episode.recorded_at.is_not(None), episode.recorded_at < cutoff),
        and_(
            episode.recorded_at.is_(None),
            episode.project_deleted_at.is_not(None),
            episode.project_deleted_at < cutoff,
        ),
    )


def _prunable(cutoff: datetime) -> Any:
    """Past the retention, and so is every later episode of the finding that
    may continue it (a reopening from the same start, unit 5-01b): a
    reversal chain leaves whole, so a chain's ``missed`` outcome never goes
    while an episode that would be judged again without it stays."""
    later = aliased(E)
    return and_(
        _past(E, cutoff),
        ~exists(
            select(literal(1))
            .where(
                later.finding_id == E.finding_id,
                later.episode_no > E.episode_no,
                later.open_cause.in_(REVERSAL_CAUSES),
                later.measured_from.is_not_distinct_from(E.measured_from),
                ~_past(later, cutoff),
            )
            .correlate(E)
        ),
    )


def prune_episodes(
    session: Session, *, retention_days: int | None = None, batch_size: int = BATCH_SIZE
) -> int:
    """Remove episodes past ``FINDING_HISTORY_RETENTION_DAYS``: a closed one
    by when its close was recorded, an open one only once its project was
    deleted that long ago, and a reversal chain only once all of it is
    (:func:`_prunable`). An episode's deadline outcome goes with it (the
    foreign key's cascade).

    By finding, ``batch_size`` findings a transaction: every prunable
    episode of a finding goes in one statement, so a run stopped between
    batches never leaves part of a chain (whose later episode would be
    judged again without its earlier ``missed``). A finding one of whose
    prunable episodes another transaction holds is left whole for the next
    run. Returns how many episodes went."""
    days = finding_history_retention_days() if retention_days is None else retention_days
    removed = 0
    last: uuid.UUID | None = None
    while True:
        now = session.execute(select(func.now())).scalar_one()
        cutoff = now - timedelta(days=days)
        query = select(E.finding_id).where(_prunable(cutoff))
        if last is not None:
            query = query.where(E.finding_id > last)
        findings = list(
            session.execute(
                query.group_by(E.finding_id).order_by(E.finding_id).limit(batch_size)
            ).scalars()
        )
        if not findings:
            session.commit()
            return removed
        last = findings[-1]
        mine = and_(E.finding_id.in_(findings), _prunable(cutoff))
        locked = session.execute(
            select(E.id, E.finding_id).where(mine).with_for_update(skip_locked=True)
        ).all()
        wanted = {
            row[0]: row[1]
            for row in session.execute(
                select(E.finding_id, func.count()).where(mine).group_by(E.finding_id)
            ).all()
        }
        held: dict[uuid.UUID, int] = {}
        for _, finding_id in locked:
            held[finding_id] = held.get(finding_id, 0) + 1
        whole = sorted(f for f, n in held.items() if wanted.get(f) == n)
        deleted = (
            len(
                session.execute(
                    delete(E)
                    .where(
                        E.id.in_([i for i, f in locked if f in set(whole)]),
                        _prunable(cutoff),
                    )
                    .returning(E.id),
                    execution_options={"synchronize_session": False},
                ).all()
            )
            if whole
            else 0
        )
        session.commit()
        removed += deleted
        log.info(
            "finding_episodes.retention.batch",
            deleted=deleted,
            findings=len(whole),
            left_locked=len(findings) - len(whole),
            retention_days=days,
        )
        if len(findings) < batch_size:
            return removed


__all__ = [
    "SCAN_OPEN_CAUSES",
    "SOURCE_PERSON",
    "SOURCE_SCAN",
    "EpisodeEvent",
    "EpisodeResult",
    "SeedSummary",
    "mark_projects_deleted",
    "measure_start",
    "paused_days_through",
    "prune_episodes",
    "record_episodes",
    "seed_open_findings",
]
