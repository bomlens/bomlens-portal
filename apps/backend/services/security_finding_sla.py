# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The remediation SLA of security check findings (stage 2a, unit 2a-12).

``security_findings.due_on`` is the last day of a finding's remediation
window. It is derived, never typed by a person, from:

* ``sla_started_at`` (D2-8: the first baseline observation, ``first_seen_at``
  for a secret, the switch time for a finding a baseline source switch
  brought in, the start of the finding it replaced for ``superseded`` and for
  a line-fingerprint move), falling back to ``first_detected_at``; a package
  finding (``sca``, ``container``) has no fallback, so a row only a pull
  request scan saw never gets a deadline (stage 2b D2b-7);
* the window of its gate and severity
  (:func:`core.config.security_finding_sla_days`:
  ``SECURITY_FINDING_SLA_DAYS_<GATE>_<SEVERITY>``, then the gate's default,
  then ``VULN_SLA_DAYS_<SEVERITY>``; ``info`` and ``unknown`` have none);
* the pauses of approved exceptions with ``pauses_sla`` (plan UI 9);
* for a package finding, the day a person committed to
  (``committed_due_on``): the earlier of it and the computed day governs, so
  a person can bring a deadline forward and never push it back (stage 2b
  D2b-4, D2b-19, :mod:`services.due_date`).

Stage 2b-09b: this is the one deadline of a package finding whose pair is cut
over and judged by the portal's own scan. Those rows are tracked here like an
upload's, and only the rows an upload alone reported in such a pair stay the
secondary source's
(:func:`services.security_check_baseline_source.row_secondary_condition`).
The SCA sweep hands the pair's alerts over at the cutover time
(:func:`legacy_due`, :func:`kept_by_sca_sweep`).

A pause stops the clock. While an in-force exception that pauses the SLA
records the finding, ``due_on`` is NULL and ``sla_paused_on`` holds the UTC
day the pause began, ``sla_paused_until`` the last day of the exception. When
the exception ends (expiry, revocation, a narrower exception that does not
pause), the days the pause took, never past that last day, are added to
``sla_paused_days`` and the deadline comes back that many days later: the
finding keeps the days it had left. Days are whole UTC days, as
``expires_on`` is; a pause that begins and ends on the same day moves
nothing.

No SLA, and no pause bookkeeping, for a finding outside the workflow
(status NULL), for a finding the secondary source reported (R14,
:func:`services.security_check_baseline_source.row_secondary_condition`)
and for an archived project's findings, which take no writes (2a-09).

:func:`refresh_pair` is the one writer. It runs under the pair's judgment
lock wherever the inputs change: after every ``active_exception_id``
recomputation (:func:`services.finding_exception_apply.recompute_pair`: the
ingest, a baseline source switch, an exception approved, revoked or
expired, a project restored), after the first state calculation, for the
rows whose committed day a person changed
(:meth:`services.sca_verdict.LockedPair.write_ownership`), and from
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
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from types import SimpleNamespace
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
    false,
    func,
    literal,
    null,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from core.config import finding_history_enabled, security_finding_sla_days
from models import FindingException, Project, SecurityCheckJudgmentState, SecurityFinding
from models.security_finding_vocab import (
    OPEN_WHILE_UNRESOLVED_STATUSES,
    PACKAGE_CHECK_TYPES,
    SLA_OPEN_STATUSES_BY_GATE,
)
from services.security_check_baseline_source import (
    portal_observation_condition,
    row_secondary_condition,
)

log = structlog.get_logger("services.security_finding_sla")

F = SecurityFinding
X = FindingException
J = SecurityCheckJudgmentState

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


def _open_sets(check_type: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The gate's SLA open set, split into the statuses that are open as such
    and those open only while the finding has no resolution time."""
    statuses = SLA_OPEN_STATUSES_BY_GATE[check_type]
    while_unresolved = tuple(s for s in statuses if s in OPEN_WHILE_UNRESOLVED_STATUSES)
    always = tuple(s for s in statuses if s not in OPEN_WHILE_UNRESOLVED_STATUSES)
    return always, while_unresolved


def is_open(check_type: str, status: str | None, resolved_at: object) -> bool:
    """:func:`open_condition` for one loaded row."""
    always, while_unresolved = _open_sets(check_type)
    return status in always or (status in while_unresolved and resolved_at is None)


def open_condition(check_type: str | None) -> ColumnElement[bool]:
    """The finding is open for the SLA (stage 2b D2b-5, D2b-19).

    ``check_type`` names the gate the caller is reading, or is ``None`` for a
    read across gates, where each row is held to its own gate's set. The
    auto-resolvable statuses are open for every gate. A package gate (``sca``,
    ``container``) also counts ``suppressed``, as its build gate does, but
    only while ``resolved_at`` is NULL: a person's closed finding that
    recurred carries a resolution time (R10) and is not open. The partial
    index ``ix_security_findings_open_due`` (0110) has the same predicate for
    the package gates and is implied by every gate's condition.
    """
    if check_type is not None:
        always, while_unresolved = _open_sets(check_type)
        condition: ColumnElement[bool] = F.status.in_(always)
        if while_unresolved:
            condition = or_(
                condition, and_(F.status.in_(while_unresolved), F.resolved_at.is_(None))
            )
        return condition
    # One arm per distinct open set, so the statement does not grow with the
    # number of gates.
    gates_by_set: dict[tuple[str, ...], list[str]] = {}
    for gate, statuses in sorted(SLA_OPEN_STATUSES_BY_GATE.items()):
        gates_by_set.setdefault(statuses, []).append(gate)
    common = sorted(set.intersection(*(set(s) for s in gates_by_set)))
    arms: list[ColumnElement[bool]] = [F.status.in_(common)]
    for statuses, gates in gates_by_set.items():
        if set(statuses) != set(common):
            arms.append(and_(F.check_type.in_(gates), open_condition(gates[0])))
    return or_(*arms)


def live_project() -> ColumnElement[bool]:
    """The finding's project is not archived. An archived project is read-only
    history: nothing in it is overdue or due soon, as the sweep never reports
    it."""
    return exists(
        select(literal(1))
        .where(Project.id == F.project_id, Project.archived_at.is_(None))
        .correlate(F)
    )


def overdue_condition(today: date) -> ColumnElement[bool]:
    """Across gates: each row by its own gate's open set."""
    return and_(
        open_condition(None),
        live_project(),
        F.due_on.is_not(None),
        F.due_on < today,
        ~pause_in_force(today),
    )


def due_soon_condition(today: date, within_days: int) -> ColumnElement[bool]:
    """Open, not paused, and the last day is today or within ``within_days``."""
    return and_(
        open_condition(None),
        live_project(),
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


def policy_due_on(check_type: str) -> ColumnElement[Any]:
    """The deadline the policy gives the row now from its start, its window
    and the pause days already counted: the formula of :func:`refresh_pair`
    without its tracked and paused conditions (NULL without a start or a
    window). Unit 5-01b reads it for a baseline source switch's close, where
    the row's ``due_on`` may already be cleared (a secondary source keeps
    no deadline)."""
    package = check_type in PACKAGE_CHECK_TYPES
    start = F.sla_started_at if package else func.coalesce(F.sla_started_at, F.first_detected_at)
    computed = (
        cast(func.timezone("UTC", start), Date) + _window_days(check_type) + F.sla_paused_days
    )
    return func.least(computed, F.committed_due_on) if package else computed


# ---------------------------------------------------------------------------
# The hand-over at the cutover (stage 2b-09b, plan 4.4, D2b-19)
# ---------------------------------------------------------------------------


def cutover_at() -> ColumnElement[Any]:
    """The cutover time of the row's own pair, NULL before the cutover."""
    return (
        select(J.sca_verdict_cutover_at)
        .where(J.project_id == F.project_id, J.check_type == F.check_type)
        .correlate(F)
        .scalar_subquery()
    )


def legacy_due(timezone_expr: Any) -> ColumnElement[Any]:
    """The deadline the SCA sweep (``tasks.vuln_sla_sweep``) gives an identity
    row: its rule (the earlier of the first detection plus
    ``VULN_SLA_DAYS_<SEVERITY>`` and the committed day, read in the
    organization's ``timezone_expr``) applied to the row's own columns.

    Both sweeps read it from the identity row, never from a scan's snapshot
    row, so they split a cut-over pair's findings by the same value: the one
    the SCA sweep keeps (:func:`kept_by_sca_sweep`) is the one the finding
    sweep leaves.
    """
    from services.vulnerability_service import _sla_expressions

    columns = SimpleNamespace(
        # As the verdict view reads it (services.sca_verdict): the cutover's
        # earliest detection, else the first sighting (stage 2b-17).
        first_detected_at=func.coalesce(F.first_detected_at, F.first_seen_at),
        due_on=F.committed_due_on,
        created_at=F.created_at,
    )
    effective: ColumnElement[Any] = _sla_expressions(
        timezone_expr, columns, severity_expr=cast(F.severity, String)
    )[3]
    return effective


def kept_by_sca_sweep(timezone_expr: Any) -> ColumnElement[bool]:
    """A finding of a cut-over pair whose SCA deadline passed before the
    cutover: the SCA sweep reports it, the finding sweep does not (plan 4.4).
    Never NULL."""
    return func.coalesce(legacy_due(timezone_expr) < cutover_at(), false())


@dataclass(frozen=True)
class SlaChange:
    """One finding whose SLA columns a refresh rewrote."""

    finding_id: uuid.UUID
    #: Days an ended pause added to ``sla_paused_days`` (0 for any other change).
    paused_days_added: int


def refresh_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    today: date,
    finding_ids: Sequence[uuid.UUID] | None = None,
) -> list[SlaChange]:
    """Bring ``due_on`` and the pause columns of one pair up to date.

    One statement. The caller holds the pair's judgment lock and commits, and
    passes the result to :func:`log_pause_ends`.

    ``finding_ids`` narrows the refresh to those rows of the pair (stage 3,
    unit 3-01): a person's committed day is written under the pair's lock and
    refreshed in the same transaction, so the deadline it brings forward is
    read at once rather than after the hourly beat. The rules are the same;
    only the rows differ. ``None`` refreshes the whole pair; an empty list
    refreshes nothing.

    A pause ends on the day it is seen to have ended, but never later than
    the day after ``sla_paused_until``, the last day of the exception that
    paused it. So a refresh that runs late, a setting switched off and on
    again, or an archived project restored weeks later adds only the days the
    exception really stood. When a pausing exception covers a finding whose
    recorded pause has already run out that way, the old pause is closed and
    a new one starts today.
    """
    # Before anything is built: an empty list must never widen to the pair.
    if finding_ids is not None and not finding_ids:
        return []
    package = check_type in PACKAGE_CHECK_TYPES
    tracked = and_(
        F.status.is_not(None),
        ~row_secondary_condition(project_id, check_type),
        ~portal_observation_condition(project_id, check_type),
    )
    in_force_until = (
        select(X.expires_on)
        .where(
            X.id == F.active_exception_id,
            X.pauses_sla.is_(True),
            X.expires_on >= today,
        )
        .correlate(F)
        .scalar_subquery()
    )
    pausing = and_(tracked, in_force_until.is_not(None))
    today_value = literal(today, Date)
    recorded = F.sla_paused_on.is_not(None)
    # The recorded pause ran out before today: its exception's last day was
    # before yesterday.
    ran_out = and_(recorded, F.sla_paused_until < today - timedelta(days=1))
    closing = and_(recorded, or_(~pausing, ran_out))
    end_day = func.least(today_value, F.sla_paused_until + 1)
    added = case(
        (closing, func.greatest(cast(end_day - F.sla_paused_on, Integer), 0)),
        else_=literal(0, Integer),
    )
    new_paused_on = case(
        (and_(pausing, closing), today_value),
        (pausing, func.coalesce(F.sla_paused_on, today_value)),
        else_=cast(null(), Date),
    )
    new_until = case((pausing, in_force_until), else_=cast(null(), Date))
    new_paused_days = F.sla_paused_days + added
    # A package finding's clock is its first baseline observation and nothing
    # else (stage 2b-09b): a row only a pull request scan saw has no state and
    # no start, and the first detection is not a substitute for one.
    start = F.sla_started_at if package else func.coalesce(F.sla_started_at, F.first_detected_at)
    days = _window_days(check_type)
    # NULL when the severity has no window.
    computed = cast(func.timezone("UTC", start), Date) + days + new_paused_days
    # D2b-4, D2b-19: a person may commit a package finding to an earlier day
    # than the policy, never a later one. LEAST skips a NULL, so a committed
    # day also gives a deadline to a severity without a window.
    due_value = func.least(computed, F.committed_due_on) if package else computed
    new_due = case(
        (and_(tracked, ~pausing, start.is_not(None)), due_value),
        else_=cast(null(), Date),
    )
    live = exists(select(literal(1)).where(Project.id == project_id, Project.archived_at.is_(None)))
    only = F.id.in_(list(finding_ids)) if finding_ids is not None else true()
    desired = (
        select(
            F.id.label("finding_id"),
            new_due.label("due_on"),
            new_paused_on.label("paused_on"),
            new_until.label("paused_until"),
            new_paused_days.label("paused_days"),
            added.label("added"),
        )
        .where(
            F.project_id == project_id,
            F.check_type == check_type,
            only,
            live,
            or_(
                F.due_on.is_distinct_from(new_due),
                F.sla_paused_on.is_distinct_from(new_paused_on),
                F.sla_paused_until.is_distinct_from(new_until),
                F.sla_paused_days != new_paused_days,
            ),
        )
        .cte("sla_refresh")
    )
    # Unit 5-01b: a deadline that passed is decided before it moves. A
    # finding whose past deadline this update would change in any direction
    # or clear (an exception approved after it, other SLA days, another
    # severity, a baseline source switch) is judged first, in this
    # transaction, on the deadline still in force; a held one keeps it.
    # Moving it earlier counts too: a held resolution made before the
    # passed deadline must still be judged against it.
    if finding_history_enabled():
        from services.finding_deadlines import judge_before_move

        # Read from the overdue rows alone, not through ``desired``, which works
        # out every row of the pair.
        moving = list(
            session.execute(
                select(F.id).where(
                    F.project_id == project_id,
                    F.check_type == check_type,
                    only,
                    live,
                    F.due_on < today,
                    F.due_on.is_distinct_from(new_due),
                )
            ).scalars()
        )
        # Not guarded: when the miss cannot be recorded, the refresh fails
        # and the deadline stays (unit 5-01b review).
        judge_before_move(session, moving, today=today)
    # Joined on the id alone: ``desired`` already holds only this pair's rows.
    # The rows of a first upload are refreshed in the transaction that inserted
    # them, so no statistics cover them and the planner expects one row. With
    # the pair repeated here it then read the whole pair once per row (15,645
    # findings took six minutes); with the id alone that plan is gone.
    statement = (
        update(F)
        .where(F.id == desired.c.finding_id)
        .values(
            due_on=desired.c.due_on,
            sla_paused_on=desired.c.paused_on,
            sla_paused_until=desired.c.paused_until,
            sla_paused_days=desired.c.paused_days,
        )
        .returning(F.id, desired.c.added)
        .execution_options(synchronize_session=False)
    )
    rows = session.execute(statement).all()
    return sorted((SlaChange(row[0], int(row[1])) for row in rows), key=lambda c: str(c.finding_id))


def log_pause_ends(changes: list[SlaChange], *, cause: str) -> int:
    """One log event per finding whose ended pause moved its deadline.

    No audit row: the columns are derived, and the exception record and its
    audit trail are enough to reconstruct them. Returns the events written.
    """
    written = 0
    for change in changes:
        if change.paused_days_added <= 0:
            continue
        log.info(
            "security_finding.sla_pause_ended",
            finding_id=str(change.finding_id),
            days_added=change.paused_days_added,
            cause=cause,
        )
        written += 1
    return written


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
    #: The busy or failed pairs, whose deadlines this pass did not refresh
    #: (unit 5-01b: the judging after it leaves them out).
    left: list[tuple[uuid.UUID, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, int]:
        return {
            "pairs": self.pairs,
            "findings_changed": self.findings_changed,
            "busy": self.busy,
            "failed": self.failed,
        }


def refresh_all(*, today: date, cause: str = "sla_refresh") -> RefreshSummary:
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
            log_pause_ends(changed, cause=cause)
        except Exception as exc:  # noqa: BLE001 - one pair must not stop the rest
            summary.left.append((project_id, check_type))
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
    "cutover_at",
    "kept_by_sca_sweep",
    "legacy_due",
    "SlaChange",
    "log_pause_ends",
    "refresh_all",
    "DUE_SOON_DAYS_DEFAULT",
    "DUE_SOON_DAYS_MAX",
    "SLA_FILTER_VALUES",
    "SLA_SEVERITIES",
    "due_soon_condition",
    "live_project",
    "no_sla_condition",
    "is_open",
    "open_condition",
    "overdue_condition",
    "pairs_to_refresh",
    "pause_in_force",
    "policy_due_on",
    "paused_condition",
    "refresh_pair",
    "sla_filter",
]
