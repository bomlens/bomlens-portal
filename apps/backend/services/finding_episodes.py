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
  ``fixed_by_scan``; a person's ``fixed`` is ``fixed_by_person``; any other
  person's close is ``closed_by_person``. ``resolved_at`` is the finding's
  (a released hold keeps its run's time), or the event time when the finding
  has none (a person's close); ``recorded_at`` is now.
* not open before, open now: an episode opens. A scan gives the cause
  (``first_detected`` or ``recurred``). A person reopening a finding is a
  reversal: the last episode gets ``reversed_at`` and the new one carries its
  ``measured_from`` on, so a false resolution cannot shorten the time to
  remediate.
* anything else (open to open, closed to closed, a person-closed finding a
  scan stops or starts showing again): nothing.

Where the time is measured from (plan section 4): a package finding from its
``sla_started_at`` only, and without one no episode opens (a row a pull
request scan alone saw is not a first detection); any other gate from
``sla_started_at``, else ``first_detected_at``. A recurrence from the
recurrence. Paused SLA days are counted within the episode only.

While ``FINDING_HISTORY_ENABLED`` is off :func:`record_episodes` returns
before any statement, and :func:`seed_open_findings` does nothing. The
group delete's :func:`mark_projects_deleted` and the retention prune run
whatever the switch says: they only change rows that exist, and with the
record never turned on there are none.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

import structlog
from sqlalchemy import Integer, String, Table, and_, cast, column, delete, func, or_, select
from sqlalchemy import update as sql_update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.config import finding_history_enabled, finding_history_retention_days
from models import Project, SecurityFinding
from models.security_finding_episode import SecurityFindingEpisode
from models.security_finding_vocab import (
    EPISODE_CLOSED_BY_PERSON,
    EPISODE_FIRST_DETECTED,
    EPISODE_FIXED_BY_PERSON,
    EPISODE_FIXED_BY_SCAN,
    EPISODE_RECURRED,
    EPISODE_REVERSED_BY_PERSON,
    EPISODE_SEEDED,
    PACKAGE_CHECK_TYPES,
    RESOLVED_STATUS,
)
from services.security_finding_sla import is_open, open_condition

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

    def __post_init__(self) -> None:
        if self.source == SOURCE_SCAN and self.cause not in (None, *SCAN_OPEN_CAUSES):
            raise ValueError(f"a scan cannot open an episode as {self.cause!r}")
        if self.source == SOURCE_PERSON and self.cause is not None:
            raise ValueError("a person's opening is a reversal; it takes no cause")


@dataclass
class EpisodeResult:
    opened: int = 0
    closed: int = 0
    reversed: int = 0

    def __iadd__(self, other: EpisodeResult) -> EpisodeResult:
        self.opened += other.opened
        self.closed += other.closed
        self.reversed += other.reversed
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
            )
            .join(Project, Project.id == F.project_id)
            .where(F.id.in_(list(batch)))
        ).all()
        for row in rows:
            found[row[0]] = _After(*row)
    return found


def _latest(session: Session, finding_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, Any]:
    """The newest episode of each finding."""
    found: dict[uuid.UUID, Any] = {}
    for batch in _chunks(sorted(set(finding_ids))):
        rows = session.execute(
            select(
                E.finding_id,
                E.id,
                E.episode_no,
                E.recorded_at,
                E.reversed_at,
                E.measured_from,
            )
            .where(E.finding_id.in_(list(batch)))
            .order_by(E.finding_id, E.episode_no.desc())
            .distinct(E.finding_id)
        ).all()
        for row in rows:
            found[row.finding_id] = row
    return found


def _close_kind(event: EpisodeEvent, after: _After) -> str:
    if event.source == SOURCE_SCAN:
        return EPISODE_FIXED_BY_SCAN
    return EPISODE_FIXED_BY_PERSON if after.status == RESOLVED_STATUS else EPISODE_CLOSED_BY_PERSON


def _close(session: Session, closing: Sequence[tuple[EpisodeEvent, _After]]) -> int:
    """Close the open episode of each finding, in one ``UPDATE ... FROM
    (VALUES ...)`` per batch. A finding with no open episode (it opened before
    the record started and was not seeded yet) has nothing to close."""
    table: Table = E.__table__  # type: ignore[assignment]
    c = table.c
    closed = 0
    for batch in _chunks(list(closing)):
        rows = []
        for event, after in batch:
            resolved_at = after.resolved_at or event.at
            rows.append(
                (
                    after.id,
                    after.group_id,
                    resolved_at,
                    _close_kind(event, after),
                    after.resolution_context,
                    after.severity,
                    paused_days_through(after, _utc_day(resolved_at)),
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
            name="closing",
        ).data(rows)
        v = data.c
        statement = (
            sql_update(table)
            .where(c.finding_id == v.finding_id, c.recorded_at.is_(None))
            .values(
                group_id=v.group_id,
                resolved_at=cast(v.resolved_at, c.resolved_at.type),
                recorded_at=func.now(),
                close_kind=cast(v.close_kind, String(24)),
                resolution_context=cast(v.resolution_context, String(32)),
                severity_at_close=cast(v.severity, c.severity_at_close.type),
                paused_days=func.greatest(cast(v.paused_total, Integer) - c.paused_days_at_open, 0),
            )
            .returning(c.id)
        )
        closed += len(session.execute(statement).all())
    return closed


def _open(session: Session, opening: Sequence[tuple[EpisodeEvent, _After]]) -> tuple[int, int]:
    """Open an episode for each finding; returns (opened, reversed)."""
    latest = _latest(session, [after.id for _, after in opening])
    inserts: list[dict[str, Any]] = []
    reversals: list[tuple[uuid.UUID, datetime]] = []
    for event, after in opening:
        start = measure_start(after)
        package = after.check_type in PACKAGE_CHECK_TYPES
        if package and after.sla_started_at is None:
            continue
        previous = latest.get(after.id)
        if previous is not None and previous.recorded_at is None:
            continue  # already open: the record and the caller disagree
        if event.source == SOURCE_PERSON:
            cause = EPISODE_REVERSED_BY_PERSON
            if previous is not None and previous.reversed_at is None:
                reversals.append((previous.id, event.at))
                measured_from = previous.measured_from
            elif previous is None:
                # Its earlier episodes are older than the record: the start
                # is known only if it never came back before.
                measured_from = start if after.reopened_count == 0 else None
            else:
                measured_from = previous.measured_from
        else:
            cause = event.cause or (EPISODE_RECURRED if previous else EPISODE_FIRST_DETECTED)
            measured_from = (start or event.at) if cause == EPISODE_FIRST_DETECTED else event.at
        inserts.append(
            {
                "finding_id": after.id,
                "project_id": after.project_id,
                "group_id": after.group_id,
                "check_type": after.check_type,
                "episode_no": (previous.episode_no + 1) if previous is not None else 1,
                "opened_at": event.at,
                "open_cause": cause,
                "opened_by_rematch": event.opened_by_rematch,
                "measured_from": measured_from,
                "paused_days_at_open": paused_days_through(after, _utc_day(event.at)),
            }
        )
    reversed_count = 0
    for batch in _chunks(reversals):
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
    opened = 0
    for chunk in _chunks(inserts):
        opened += len(
            session.execute(
                pg_insert(E).values(list(chunk)).on_conflict_do_nothing().returning(E.id)
            ).all()
        )
    return opened, reversed_count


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
        result.closed = _close(session, closing)
    if opening:
        result.opened, result.reversed = _open(session, opening)
    return result


# ---------------------------------------------------------------------------
# Seeding: findings open when the record starts
# ---------------------------------------------------------------------------


@dataclass
class SeedSummary:
    seeded: int = 0
    skipped_locked: int = 0
    batches: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "seeded": self.seeded,
            "skipped_locked": self.skipped_locked,
            "batches": self.batches,
        }


def _seed_candidates() -> Any:
    """Open findings of live projects with no open episode."""
    package_start = and_(F.check_type.in_(PACKAGE_CHECK_TYPES), F.sla_started_at.is_not(None))
    other = ~F.check_type.in_(PACKAGE_CHECK_TYPES)
    no_open_episode = ~(
        select(E.id).where(E.finding_id == F.id, E.recorded_at.is_(None)).correlate(F).exists()
    )
    return (
        select(F.id)
        .join(Project, Project.id == F.project_id)
        .where(
            open_condition(None),
            or_(package_start, other),
            Project.archived_at.is_(None),
            no_open_episode,
        )
    )


def seed_open_findings(session: Session, *, batch_size: int = BATCH_SIZE) -> SeedSummary:
    """Open a ``seeded`` episode for every open finding that has none: the
    findings that were open when the record started, or that opened while it
    was off. Idempotent: a finding with an open episode is passed over, and
    the partial unique index refuses a second one.

    A finding whose start is known (it never came back, ``reopened_count``
    0) is measured from it; any other is measured from nowhere (NULL) and
    left out of time to remediate. A resolved finding gets nothing.

    One transaction per batch. Each batch locks its finding rows ``FOR UPDATE
    SKIP LOCKED``: a finding a writer holds is left for the next run, and a
    writer that comes after the lock waits for the commit and then closes
    the seeded episode itself. Nothing while the switch is off."""
    summary = SeedSummary()
    if not finding_history_enabled():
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
        summary.skipped_locked += len(candidates) - len(locked)
        if locked:
            now = session.execute(select(func.now())).scalar_one()
            after = _load_after(session, locked)
            rows = []
            for finding_id in sorted(after):
                row = after[finding_id]
                start = measure_start(row)
                rows.append(
                    {
                        "finding_id": row.id,
                        "project_id": row.project_id,
                        "group_id": row.group_id,
                        "check_type": row.check_type,
                        "episode_no": 1,
                        "opened_at": now,
                        "open_cause": EPISODE_SEEDED,
                        "opened_by_rematch": False,
                        "measured_from": start if row.reopened_count == 0 else None,
                        "paused_days_at_open": paused_days_through(row, _utc_day(now)),
                    }
                )
            _number_after_closed(session, rows)
            for chunk in _chunks(rows):
                summary.seeded += len(
                    session.execute(
                        pg_insert(E).values(list(chunk)).on_conflict_do_nothing().returning(E.id)
                    ).all()
                )
        session.commit()
        summary.batches += 1
        log.info("finding_episodes.seed.batch", seeded=summary.seeded, batch=summary.batches)
        if len(candidates) < batch_size:
            return summary


def _number_after_closed(session: Session, rows: list[dict[str, Any]]) -> None:
    """A finding with closed episodes (it opened again while the record was
    off) gets the next number."""
    latest = _latest(session, [row["finding_id"] for row in rows])
    for row in rows:
        previous = latest.get(row["finding_id"])
        if previous is not None:
            row["episode_no"] = previous.episode_no + 1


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


def _prunable(cutoff: datetime) -> Any:
    return or_(
        E.recorded_at < cutoff,
        and_(E.recorded_at.is_(None), E.project_deleted_at < cutoff),
    )


def prune_episodes(
    session: Session, *, retention_days: int | None = None, batch_size: int = BATCH_SIZE
) -> int:
    """Remove episodes past ``FINDING_HISTORY_RETENTION_DAYS``: a closed one
    by when its close was recorded, an open one only once its project was
    deleted that long ago. Commits after each batch; returns how many went."""
    days = finding_history_retention_days() if retention_days is None else retention_days
    removed = 0
    while True:
        now = session.execute(select(func.now())).scalar_one()
        cutoff = now - timedelta(days=days)
        ids = list(
            session.execute(
                select(E.id)
                .where(_prunable(cutoff))
                .order_by(E.id)
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            ).scalars()
        )
        if not ids:
            session.commit()
            return removed
        deleted = len(
            session.execute(
                delete(E).where(E.id.in_(ids), _prunable(cutoff)).returning(E.id),
                execution_options={"synchronize_session": False},
            ).all()
        )
        session.commit()
        removed += deleted
        log.info("finding_episodes.retention.batch", deleted=deleted, retention_days=days)
        if not deleted or len(ids) < batch_size:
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
