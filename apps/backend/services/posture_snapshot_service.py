# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Daily posture snapshots (stage 5, unit 5-02): measure, record, mark, prune.

What a row holds comes from the functions the screens read through, called
as they are:

* the gate states and the maturity level from
  :func:`services.coverage_service.coverage_for_projects`, which
  ``GET /v1/dashboard/devsecops`` and a project's DevSecOps tab read;
* the open, overdue, held and excepted findings from
  :func:`services.security_finding_read_service.posture_counts`, the
  predicates of the findings list's filters.

Nothing here restates a condition, so a snapshot cannot disagree with the
screens on the day it was taken. ``tests/integration/test_posture_snapshots.py``
holds the two equal through the routes.

The sweep (:func:`run_snapshot_sweep`) measures every live project that has
no ``measured`` row for the UTC day, each in its own transaction, so one
project that fails does not stop the others. A project whose measurement
raises gets a ``failed`` row; the next run of the same day measures it again
and the ``measured`` row replaces the ``failed`` one. Rules of the write,
kept in the statement itself (:func:`record_statement`):

* a ``measured`` row replaces only a ``failed`` row of the same day;
* a ``failed`` row replaces nothing.

The sweep writes the day of the moment it measures, never an earlier one: a
day the beat did not run, or ran with the switch off, stays empty.

Archived projects are not measured, from the day they are archived; their
earlier rows stay. Deleting a group removes its archived projects, and
:func:`mark_projects_deleted` writes ``project_deleted_at`` on their rows in
that transaction.

Every write, ``measured`` or ``failed``, first locks the project row
``FOR SHARE`` and reads its archive state and group under that lock. An
archive is an ``UPDATE`` of the project row and a group delete removes only
archived projects, so either the archive waits for the row to commit (and the
delete that follows marks it), or the write sees the archive and writes
nothing. No row is written for a project after its archive commits.

One project is measured in one ``REPEATABLE READ`` transaction: the maturity
and the four counts come from the same snapshot, and every date in them is
the UTC day of ``measured_at``.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import delete, exists, func, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Row
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import Insert

from core.config import (
    POSTURE_SNAPSHOT_RETENTION_MIN_DAYS,
    posture_snapshot_retention_days,
    posture_snapshots_enabled,
)
from models import Project
from models.posture_snapshot import (
    POSTURE_SNAPSHOT_SCHEMA_VERSION,
    POSTURE_SNAPSHOT_STATE_FAILED,
    POSTURE_SNAPSHOT_STATE_MEASURED,
    PostureDailySnapshot,
)
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.coverage_service import coverage_for_projects, maturity_catalog
from services.security_finding_read_service import posture_counts

log = structlog.get_logger("posture_snapshot.service")

S = PostureDailySnapshot

#: How long one sweep measures before it stops and leaves the rest of the
#: day's projects to the next hourly run. Below the default soft time limit
#: (2,400 seconds) and the hour between runs, so two runs never overlap.
SWEEP_BUDGET_SECONDS = 1800
#: Rows removed by one transaction of the retention prune.
PRUNE_BATCH = 5000

_KEY = ("project_id", "day")


def utc_day(moment: datetime) -> date:
    """The UTC date of an aware moment: the ``day`` of its row."""
    if moment.tzinfo is None:
        raise ValueError("a snapshot moment must be timezone-aware")
    return moment.astimezone(UTC).date()


@dataclass(frozen=True)
class Measurement:
    """One project's values, as the row stores them."""

    maturity_level: int
    check_states: dict[str, str]
    open_counts: dict[str, dict[str, int]]
    overdue_counts: dict[str, dict[str, int]]
    held_counts: dict[str, dict[str, int]]
    exception_counts: dict[str, dict[str, int]]
    catalog_version: int


async def measure_project(
    session: AsyncSession, project_id: uuid.UUID, *, now: datetime
) -> Measurement:
    """The project's posture at ``now``, read through the screens' functions.
    Every date the counts compare against is the UTC day of ``now``."""
    coverage = (await coverage_for_projects(session, [project_id], now=now))[project_id]
    counts = await posture_counts(session, project_id, today=utc_day(now))
    return Measurement(
        maturity_level=coverage.maturity.level,
        check_states={c: coverage.gates[c].state for c in CHECK_TYPE_VALUES},
        open_counts=counts.open,
        overdue_counts=counts.overdue,
        held_counts=counts.held,
        exception_counts=counts.excepted,
        catalog_version=int(maturity_catalog()["version"]),
    )


def record_statement(
    *,
    project_id: uuid.UUID,
    group_id: uuid.UUID,
    measured_at: datetime,
    measurement: Measurement | None,
) -> Insert:
    """The write of one row: ``measured`` with values, ``failed`` without.

    The statement keeps the day's rules on its own, whatever the caller read
    before: a ``measured`` row replaces only a ``failed`` row of its day, a
    ``failed`` row never replaces anything.
    """
    values: dict[str, Any] = {
        "project_id": project_id,
        "day": utc_day(measured_at),
        "group_id": group_id,
        "measured_at": measured_at,
        "schema_version": POSTURE_SNAPSHOT_SCHEMA_VERSION,
    }
    if measurement is None:
        values["state"] = POSTURE_SNAPSHOT_STATE_FAILED
        return pg_insert(S).values(**values).on_conflict_do_nothing(index_elements=list(_KEY))
    values.update(
        state=POSTURE_SNAPSHOT_STATE_MEASURED,
        maturity_level=measurement.maturity_level,
        check_states=measurement.check_states,
        open_counts=measurement.open_counts,
        overdue_counts=measurement.overdue_counts,
        held_counts=measurement.held_counts,
        exception_counts=measurement.exception_counts,
        catalog_version=measurement.catalog_version,
    )
    statement = pg_insert(S).values(**values)
    replaced = {k: statement.excluded[k] for k in values if k not in _KEY}
    return statement.on_conflict_do_update(
        index_elements=list(_KEY),
        set_=replaced,
        where=S.state == POSTURE_SNAPSHOT_STATE_FAILED,
    )


async def _due_projects(session: AsyncSession, day: date) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """Live projects with no ``measured`` row for ``day``, in id order."""
    measured = exists(
        select(S.project_id).where(
            S.project_id == Project.id,
            S.day == day,
            S.state == POSTURE_SNAPSHOT_STATE_MEASURED,
        )
    )
    rows = await session.execute(
        select(Project.id, Project.group_id)
        .where(Project.archived_at.is_(None), ~measured)
        .order_by(Project.id)
    )
    return [(row[0], row[1]) for row in rows.all()]


@dataclass
class SweepSummary:
    enabled: bool = True
    measured: int = 0
    failed: int = 0
    #: Archived or deleted between the listing and the write.
    skipped: int = 0
    #: The day already had a ``measured`` row (another run wrote it first):
    #: this attempt changed no row.
    kept: int = 0
    #: The measurement failed and the day's row was already ``failed``: the
    #: row stays as it was.
    unchanged: int = 0
    #: Left for the next run when the budget ran out.
    remaining: int = 0
    #: Failures whose ``failed`` row could not be written either.
    unrecorded: int = 0
    failed_project_ids: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
        return {
            "enabled": True,
            "measured": self.measured,
            "failed": self.failed,
            "skipped": self.skipped,
            "kept": self.kept,
            "unchanged": self.unchanged,
            "remaining": self.remaining,
            "unrecorded": self.unrecorded,
        }


def _now() -> datetime:
    return datetime.now(tz=UTC)


#: The isolation of one project's measurement and write.
MEASURE_ISOLATION = "REPEATABLE READ"

#: Attempts at one project's transaction when it hits a serialization
#: failure: a concurrent run committed the day's ``failed`` row, or an archive
#: the project row, after this transaction's snapshot.
MEASURE_ATTEMPTS = 3
_SERIALIZATION_FAILURE = "40001"

# What one attempt did to the day's row.
WRITTEN = "written"
KEPT = "kept"
UNCHANGED = "unchanged"
GONE = "gone"


def _is_serialization_failure(exc: BaseException) -> bool:
    return (
        isinstance(exc, DBAPIError)
        and getattr(exc.orig, "sqlstate", None) == _SERIALIZATION_FAILURE
    )


async def _lock_live_project(session: AsyncSession, project_id: uuid.UUID) -> Row[Any] | None:
    """The project's group, read ``FOR SHARE``; None when it is gone or
    archived. The lock holds until the write commits, so an archive (and the
    group delete after it) waits for the row instead of passing it."""
    project = (
        await session.execute(
            select(Project.group_id, Project.archived_at)
            .where(Project.id == project_id)
            .with_for_update(read=True)
        )
    ).one_or_none()
    if project is None or project.archived_at is not None:
        return None
    return project


async def _measure_and_record(engine: AsyncEngine, project_id: uuid.UUID, moment: datetime) -> str:
    """:func:`_measure_once`, started again with the same ``moment`` when it
    hits a serialization failure, so a success still replaces a ``failed``
    row that a concurrent run committed first. The last failure is raised."""
    attempt = 0
    while True:
        attempt += 1
        try:
            return await _measure_once(engine, project_id, moment)
        except DBAPIError as exc:
            if attempt >= MEASURE_ATTEMPTS or not _is_serialization_failure(exc):
                raise
            log.info(
                "posture_snapshot.measure_retried", project_id=str(project_id), attempt=attempt
            )


async def _measure_once(engine: AsyncEngine, project_id: uuid.UUID, moment: datetime) -> str:
    """Measure one project and write its ``measured`` row in one
    ``REPEATABLE READ`` transaction."""
    bind = engine.execution_options(isolation_level=MEASURE_ISOLATION)
    async with AsyncSession(bind) as session, session.begin():
        project = await _lock_live_project(session, project_id)
        if project is None:
            return GONE
        measurement = await measure_project(session, project_id, now=moment)
        written = await session.execute(
            record_statement(
                project_id=project_id,
                group_id=project.group_id,
                measured_at=moment,
                measurement=measurement,
            ).returning(S.project_id)
        )
        return WRITTEN if written.first() is not None else KEPT


async def _record_failure(engine: AsyncEngine, project_id: uuid.UUID, moment: datetime) -> str:
    """Write the day's ``failed`` row, under the same lock as a success.
    ``KEPT`` when the day already had a ``measured`` row, ``UNCHANGED`` when
    it already had a ``failed`` one."""
    async with AsyncSession(engine) as session, session.begin():
        project = await _lock_live_project(session, project_id)
        if project is None:
            return GONE
        written = await session.execute(
            record_statement(
                project_id=project_id,
                group_id=project.group_id,
                measured_at=moment,
                measurement=None,
            ).returning(S.project_id)
        )
        if written.first() is not None:
            return WRITTEN
        state = (
            await session.execute(
                select(S.state).where(S.project_id == project_id, S.day == utc_day(moment))
            )
        ).scalar_one_or_none()
        return KEPT if state == POSTURE_SNAPSHOT_STATE_MEASURED else UNCHANGED


async def run_snapshot_sweep(
    engine: AsyncEngine,
    *,
    clock: Callable[[], datetime] = _now,
    budget_seconds: float = SWEEP_BUDGET_SECONDS,
) -> SweepSummary:
    """One run of the beat. Returns before reading anything while
    ``POSTURE_SNAPSHOTS_ENABLED`` is off.

    The counters say what happened to the day's row: ``measured`` and
    ``failed`` count rows this run wrote in that state, ``kept`` the
    attempts that found the day already measured, ``unchanged`` the failures
    that found it already failed.
    """
    if not posture_snapshots_enabled():
        return SweepSummary(enabled=False)
    summary = SweepSummary()
    started = time.monotonic()
    async with AsyncSession(engine) as session:
        due = await _due_projects(session, utc_day(clock()))
    for index, (project_id, _group_id) in enumerate(due):
        if time.monotonic() - started > budget_seconds:
            summary.remaining = len(due) - index
            break
        moment = clock()
        try:
            outcome = await _measure_and_record(engine, project_id, moment)
        except Exception:
            log.exception("posture_snapshot.measure_failed", project_id=str(project_id))
        else:
            if outcome == WRITTEN:
                summary.measured += 1
            elif outcome == KEPT:
                summary.kept += 1
            else:
                summary.skipped += 1
            continue
        try:
            outcome = await _record_failure(engine, project_id, moment)
        except Exception:
            summary.failed += 1
            summary.unrecorded += 1
            summary.failed_project_ids.append(str(project_id))
            log.exception("posture_snapshot.failed_row_not_written", project_id=str(project_id))
            continue
        if outcome == WRITTEN:
            summary.failed += 1
            summary.failed_project_ids.append(str(project_id))
        elif outcome == UNCHANGED:
            summary.unchanged += 1
            summary.failed_project_ids.append(str(project_id))
        elif outcome == KEPT:
            summary.kept += 1
        else:
            summary.skipped += 1
    log.info("posture_snapshot.sweep_done", **summary.as_dict())
    return summary


async def mark_projects_deleted(session: AsyncSession, project_ids: Sequence[uuid.UUID]) -> int:
    """Write ``project_deleted_at`` on the rows of projects being deleted, in
    the caller's transaction (the group delete), and return how many rows it
    marked. Rows already marked keep their time.

    Runs whatever the switch says: rows written while it was on must still
    say their project is gone after it is turned off. With no rows (the
    switch never on) it is one ``UPDATE`` on the primary key's leading column
    that changes nothing."""
    if not project_ids:
        return 0
    result: Any = await session.execute(
        update(S)
        .where(S.project_id.in_(list(project_ids)), S.project_deleted_at.is_(None))
        .values(project_deleted_at=func.now()),
        execution_options={"synchronize_session": False},
    )
    return int(result.rowcount or 0)


def prune_old_snapshots(session: Session, *, retention_days: int | None = None) -> int:
    """Remove rows whose day is more than the retention before today (UTC).
    Commits after each batch and returns how many rows went. Refuses a
    retention under the minimum, whoever passes it."""
    days = posture_snapshot_retention_days() if retention_days is None else retention_days
    if days < POSTURE_SNAPSHOT_RETENTION_MIN_DAYS:
        raise ValueError(
            f"posture snapshot retention {days} is under the minimum of "
            f"{POSTURE_SNAPSHOT_RETENTION_MIN_DAYS} days"
        )
    today = session.execute(select(func.timezone("UTC", func.now()))).scalar_one().date()
    cutoff = today - timedelta(days=days)
    removed = 0
    while True:
        batch = (
            select(S.project_id, S.day)
            .where(S.day < cutoff)
            .limit(PRUNE_BATCH)
            .with_for_update(skip_locked=True)
        )
        result: Any = session.execute(
            delete(S).where(tuple_(S.project_id, S.day).in_(batch)),
            execution_options={"synchronize_session": False},
        )
        deleted = int(result.rowcount or 0)
        session.commit()
        removed += deleted
        if not deleted or deleted < PRUNE_BATCH:
            break
    log.info("posture_snapshot.pruned", deleted=removed, retention_days=days, cutoff=str(cutoff))
    return removed


__all__ = [
    "PRUNE_BATCH",
    "SWEEP_BUDGET_SECONDS",
    "Measurement",
    "SweepSummary",
    "mark_projects_deleted",
    "measure_project",
    "prune_old_snapshots",
    "record_statement",
    "run_snapshot_sweep",
    "utc_day",
]
