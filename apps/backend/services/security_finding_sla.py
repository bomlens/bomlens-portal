# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The remediation SLA of security check findings (stage 2a, unit 2a-12).

``security_findings.due_on`` is the last day of a finding's remediation
window. It is derived, never typed by a person, from:

* ``sla_started_at`` (D2-8: the first baseline observation, ``first_seen_at``
  for a secret, the switch time for a finding a baseline source switch
  brought in, the start of the finding it replaced for ``superseded`` and for
  a line-fingerprint move), falling back to ``first_detected_at``;
* the window of its gate and severity
  (:func:`core.config.security_finding_sla_days`; ``info`` and ``unknown``
  have none);
* the pauses of approved exceptions with ``pauses_sla`` (plan UI 9).

A pause stops the clock. While an in-force exception that pauses the SLA
records the finding, ``due_on`` is NULL and ``sla_paused_on`` holds the UTC
day the pause began. When the exception ends (expiry, revocation, a narrower
exception that does not pause), the days the pause took are added to
``sla_paused_days`` and the deadline comes back that many days later: the
finding keeps the days it had left. Days are whole UTC days, as
``expires_on`` is; a pause that begins and ends on the same day moves
nothing.

No SLA, and no pause bookkeeping, for a finding outside the workflow
(status NULL), for a finding of a gate whose uploads are the secondary
source (R14, :func:`services.security_check_baseline_source.secondary_condition`)
and for an archived project's findings, which take no writes (2a-09).

:func:`refresh_pair` is the one writer. It runs under the pair's judgment
lock wherever the inputs change: after every ``active_exception_id``
recomputation (:func:`services.finding_exception_apply.recompute_pair`: the
ingest, a baseline source switch, an exception approved, revoked or
expired, a project restored), after the first state calculation, and from
the hourly beat for what nothing else announces (a window changed in the
environment, an exception whose last day passed before its expiry sweep).
It writes only rows whose value changes, so a rerun is a no-op. These are
derived columns, so no audit row is written for them (R13 covers the
finding's status and the exception record, which have their own).

Reads use :func:`overdue_condition` and the other SQL conditions below with
the live exception (``expires_on >= today``), so a pause that the hourly beat
has not closed yet never reads as overdue.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

import structlog
from sqlalchemy import (
    Date,
    Integer,
    String,
    and_,
    case,
    cast,
    exists,
    func,
    literal,
    null,
    or_,
    select,
    update,
)
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from core.config import security_finding_sla_days
from models import FindingException, Project, SecurityFinding
from models.security_finding_vocab import AUTO_RESOLVABLE_STATUSES
from services.security_check_baseline_source import secondary_condition

log = structlog.get_logger("services.security_finding_sla")

F = SecurityFinding
X = FindingException

#: Severities that can carry a window (``info`` and ``unknown`` never do).
SLA_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")

#: The list's ``sla`` filter values.
SLA_FILTER_VALUES: tuple[str, ...] = ("overdue", "due_soon", "paused", "none")
DUE_SOON_DAYS_DEFAULT = 7
DUE_SOON_DAYS_MAX = 365


def pause_in_force(today: date) -> ColumnElement[bool]:
    """The recorded exception applies today and stops the clock."""
    return exists(
        select(literal(1))
        .where(
            X.id == F.active_exception_id,
            X.pauses_sla.is_(True),
            X.expires_on >= today,
        )
        .correlate(F)
    )


def open_condition() -> ColumnElement[bool]:
    return F.status.in_(AUTO_RESOLVABLE_STATUSES)


def overdue_condition(today: date) -> ColumnElement[bool]:
    return and_(
        open_condition(),
        F.due_on.is_not(None),
        F.due_on < today,
        ~pause_in_force(today),
    )


def due_soon_condition(today: date, within_days: int) -> ColumnElement[bool]:
    """Open, not paused, and the last day is today or within ``within_days``."""
    return and_(
        open_condition(),
        F.due_on.is_not(None),
        F.due_on >= today,
        F.due_on <= today + timedelta(days=within_days),
        ~pause_in_force(today),
    )


def paused_condition(today: date) -> ColumnElement[bool]:
    return and_(F.status.is_not(None), pause_in_force(today))


def no_sla_condition(today: date) -> ColumnElement[bool]:
    """No deadline and no pause: outside the workflow, a severity without a
    window, the secondary source, or not refreshed yet."""
    return and_(F.due_on.is_(None), ~paused_condition(today))


def sla_filter(value: str, today: date, within_days: int) -> ColumnElement[bool]:
    if value == "overdue":
        return overdue_condition(today)
    if value == "due_soon":
        return due_soon_condition(today, within_days)
    if value == "paused":
        return paused_condition(today)
    if value == "none":
        return no_sla_condition(today)
    raise ValueError(value)


def _window_days(check_type: str) -> ColumnElement[Any]:
    """The gate's window for the row's severity, NULL for none."""
    whens = [
        (cast(F.severity, String) == severity, literal(days, Integer))
        for severity in SLA_SEVERITIES
        if (days := security_finding_sla_days(check_type, severity)) is not None
    ]
    if not whens:  # pragma: no cover - every gate has a window for these four
        return cast(null(), Integer)
    return case(*whens, else_=cast(null(), Integer))


def refresh_pair(
    session: Session, project_id: uuid.UUID, check_type: str, *, today: date
) -> list[uuid.UUID]:
    """Bring ``due_on`` and the pause columns of one pair up to date.

    One statement. The caller holds the pair's judgment lock and commits.
    Returns the ids of the findings whose columns changed.
    """
    tracked = and_(F.status.is_not(None), ~secondary_condition(project_id, check_type))
    pausing = and_(tracked, pause_in_force(today))
    today_value = literal(today, Date)
    new_paused_on = case((pausing, func.coalesce(F.sla_paused_on, today_value)), else_=null())
    ended = case(
        (
            and_(F.sla_paused_on.is_not(None), ~pausing),
            func.greatest(cast(today_value - F.sla_paused_on, Integer), 0),
        ),
        else_=literal(0, Integer),
    )
    new_paused_days = F.sla_paused_days + ended
    start = func.coalesce(F.sla_started_at, F.first_detected_at)
    days = _window_days(check_type)
    new_due = case(
        (
            and_(tracked, ~pausing, start.is_not(None), days.is_not(None)),
            cast(func.timezone("UTC", start), Date) + days + new_paused_days,
        ),
        else_=cast(null(), Date),
    )
    live = exists(select(literal(1)).where(Project.id == project_id, Project.archived_at.is_(None)))
    statement = (
        update(F)
        .where(
            F.project_id == project_id,
            F.check_type == check_type,
            live,
            or_(
                F.due_on.is_distinct_from(new_due),
                F.sla_paused_on.is_distinct_from(new_paused_on),
                F.sla_paused_days != new_paused_days,
            ),
        )
        .values(due_on=new_due, sla_paused_on=new_paused_on, sla_paused_days=new_paused_days)
        .returning(F.id)
        .execution_options(synchronize_session=False)
    )
    return sorted(session.execute(statement).scalars(), key=str)


def pairs_to_refresh(session: Session) -> list[tuple[uuid.UUID, str]]:
    """Pairs with a finding that has a state or carries SLA columns, in lock
    order. The columns case covers a finding that lost its state's SLA (the
    gate became the secondary source) and still has to be cleared."""
    rows = session.execute(
        select(F.project_id, F.check_type)
        .where(
            or_(
                F.status.is_not(None),
                F.due_on.is_not(None),
                F.sla_paused_on.is_not(None),
            )
        )
        .distinct()
    ).all()
    return sorted(((row[0], row[1]) for row in rows), key=lambda p: (str(p[0]), p[1]))


@dataclass
class RefreshSummary:
    pairs: int = 0
    findings_changed: int = 0
    busy: int = 0
    failed: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "pairs": self.pairs,
            "findings_changed": self.findings_changed,
            "busy": self.busy,
            "failed": self.failed,
        }


def refresh_all(*, today: date) -> RefreshSummary:
    """Refresh every pair, one transaction each, under the pair's judgment
    lock with the workers' bounded wait. A pair an upload holds past that
    wait, or one that fails, is left to the next pass and does not stop the
    others. Idempotent: a second pass over unchanged inputs writes nothing.
    """
    from core.db import sync_session_scope
    from services.finding_exception_expiry import _worker_lock, is_busy

    summary = RefreshSummary()
    with sync_session_scope() as session:
        pairs = pairs_to_refresh(session)
        session.rollback()
    for project_id, check_type in pairs:
        try:
            with sync_session_scope() as session:
                _worker_lock(session, project_id, check_type)
                changed = refresh_pair(session, project_id, check_type, today=today)
                session.commit()
        except Exception as exc:  # noqa: BLE001 - one pair must not stop the rest
            if is_busy(exc):
                summary.busy += 1
                log.warning(
                    "security_finding.sla_refresh.busy",
                    project_id=str(project_id),
                    check_type=check_type,
                )
                continue
            summary.failed += 1
            log.error(
                "security_finding.sla_refresh.failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
            )
            continue
        summary.pairs += 1
        summary.findings_changed += len(changed)
    return summary


__all__ = [
    "RefreshSummary",
    "refresh_all",
    "DUE_SOON_DAYS_DEFAULT",
    "DUE_SOON_DAYS_MAX",
    "SLA_FILTER_VALUES",
    "SLA_SEVERITIES",
    "due_soon_condition",
    "no_sla_condition",
    "open_condition",
    "overdue_condition",
    "pairs_to_refresh",
    "pause_in_force",
    "paused_condition",
    "refresh_pair",
    "sla_filter",
]
