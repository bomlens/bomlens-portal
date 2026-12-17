# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which approved exception each finding records (stage 2a, unit 2a-11, R11).

``security_findings.active_exception_id`` names the approved exception that
covers the finding today, or NULL. Reads look at that column only. It is
written in one place, :func:`recompute_pair`, for one ``(project_id,
check_type)`` at a time under that pair's judgment lock, by everything that
can change the answer:

* the approval of an exception (:mod:`services.finding_approval_service`),
  its revocation (:mod:`services.finding_exception_service`) and its expiry
  (:mod:`services.finding_exception_expiry`), through
  :func:`refresh_exception`, which takes the lock of every pair the exception
  can cover, in sorted order, and recomputes each;
* the ingest (:mod:`services.security_finding_ingest`), which already holds
  its pair's lock and recomputes that pair after judging a run, so a finding
  that appears after an exception was approved records it too.

Recomputing a whole pair rather than setting one exception's id keeps the
answer the same whichever path got there: when two approved exceptions cover
a finding, the narrowest scope wins
(:func:`services.finding_exception_rules.precedence`), and when that one ends
the finding moves to the next instead of losing its exception.

An exception applies through its ``expires_on`` (UTC); a row the sweep has not
reached yet is not applied anew after that day.

Every recomputation also refreshes the pair's SLA columns
(:func:`services.security_finding_sla.refresh_pair`, unit 2a-12): an exception
with ``pauses_sla`` stops the clock while it is recorded.

Sync SQLAlchemy. The API calls it through ``AsyncSession.run_sync``, so the
ingest, the sweep and the API run the same statements. Every changed finding
is returned so the caller writes one audit row for it (R13);
:func:`audit_rows` builds them.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from sqlalchemy import Text, and_, case, cast, false, literal, null, or_, select, update
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session

from core.audit import mask_sensitive_columns
from models import FindingException, Project, SecurityFinding
from models.auth import Group
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import EXCEPTION_ACTIVE_STATUS
from services.finding_exception_rules import Candidate, precedence, sql_regex
from services.group_inheritance import inherited_path, reached_by
from services.security_check_baseline_source import (
    portal_observation_condition,
    row_secondary_condition,
)

F = SecurityFinding
X = FindingException

#: Takes the judgment lock of one pair. The API's version spends one request
#: deadline; the sweep's waits as the ingest does.
PairLocker = Callable[[Session, uuid.UUID, str], None]

#: ``diff.reason`` of the audit rows, one per finding whose exception changed.
REASON_APPLIED = "security_finding_exception_applied"
REASON_CLEARED = "security_finding_exception_cleared"


@dataclass(frozen=True)
class ExceptionChange:
    """One finding whose recorded exception changed."""

    finding_id: uuid.UUID
    project_id: uuid.UUID
    check_type: str
    previous: uuid.UUID | None
    current: uuid.UUID | None


def group_chain(session: Session, project_id: uuid.UUID) -> list[uuid.UUID]:
    """The project's group and the ancestors whose group rules reach it
    (none with ``GROUP_CASCADE_ENABLED`` off)."""
    found = session.execute(
        select(Project.group_id, Group.path)
        .join(Group, Group.id == Project.group_id)
        .where(Project.id == project_id)
    ).first()
    if found is None:
        return []
    return [found[0], *inherited_path(found[1])]


def _archived(session: Session, project_id: uuid.UUID) -> bool:
    return (
        session.execute(
            select(Project.archived_at.is_not(None)).where(Project.id == project_id)
        ).scalar_one_or_none()
        is True
    )


def candidates(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    today: date,
    assume_active: Collection[uuid.UUID] = (),
    assume_inactive: Collection[uuid.UUID] = (),
) -> list[Candidate]:
    """Approved exceptions in force today that may cover findings of the pair.

    ``assume_active`` and ``assume_inactive`` let the approval path count a
    row whose new status is not flushed yet (one audit row per change: the
    approval and the exception flush once, after this runs).
    """
    chain = group_chain(session, project_id)
    in_force = X.status == EXCEPTION_ACTIVE_STATUS
    if assume_active:
        in_force = or_(in_force, X.id.in_(list(assume_active)))
    where = [
        in_force,
        X.expires_on >= today,
        or_(
            and_(
                X.project_id == project_id,
                or_(
                    X.check_type == check_type,
                    and_(X.check_type.is_(None), X.scope_kind == "path_pattern"),
                ),
            ),
            and_(
                X.scope_kind == "group_rule",
                X.check_type == check_type,
                X.group_id.in_(chain) if chain else false(),
            ),
        ),
    ]
    if assume_inactive:
        where.append(X.id.not_in(list(assume_inactive)))
    rows = session.execute(
        select(
            X.id,
            X.scope_kind,
            X.security_finding_id,
            X.rule_id,
            X.path_pattern,
            X.expires_on,
        ).where(*where)
    ).all()
    found = [
        Candidate(
            id=row[0],
            scope_kind=row[1],
            security_finding_id=row[2],
            rule_id=row[3],
            path_pattern=row[4],
            expires_on=row[5],
        )
        for row in rows
    ]
    return sorted(found, key=precedence)


def _covers(candidate: Candidate) -> Any:
    """SQL reading of :func:`services.finding_exception_rules.covers`."""
    if candidate.scope_kind == "finding":
        return F.id == candidate.security_finding_id
    if candidate.scope_kind in ("project_rule", "group_rule"):
        return F.rule_id == candidate.rule_id
    assert candidate.path_pattern is not None
    matches = and_(
        F.location_uri.is_not(None),
        F.location_uri.op("~")(cast(literal(sql_regex(candidate.path_pattern)), Text)),
    )
    if candidate.rule_id is not None:
        return and_(F.rule_id == candidate.rule_id, matches)
    return matches


def recompute_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    today: date,
    assume_active: Collection[uuid.UUID] = (),
    assume_inactive: Collection[uuid.UUID] = (),
) -> list[ExceptionChange]:
    """Write ``active_exception_id`` for every finding of the pair whose answer
    changed, in one statement. The caller holds the pair's judgment lock.

    A finding of the secondary source (R14, by the row: unit 2b-11,
    :func:`services.security_check_baseline_source.row_secondary_condition`)
    records no exception: it has no state, so nothing is accepted on it. On a
    gate whose uploads are secondary that is every upload's finding; on a
    pair the portal's own scan judges, the rows the portal has seen record
    exceptions like any finding (and their SLA pause follows). A cleared
    finding is recorded again when its source becomes the baseline.

    An archived project's findings record none either, as they take no other
    change (2a-09): a recomputation clears them, and the next change of an
    exception or upload after the project is restored records them again.
    """
    found = (
        []
        if _archived(session, project_id)
        else candidates(
            session,
            project_id,
            check_type,
            today=today,
            assume_active=assume_active,
            assume_inactive=assume_inactive,
        )
    )
    if found:
        chosen: Any = case(
            # Stage 2b-02: no exception covers a row only the portal's own
            # scan has seen while the portal does not judge the pair.
            (
                portal_observation_condition(project_id, check_type),
                cast(null(), PG_UUID(as_uuid=True)),
            ),
            # Unit 2b-11: the secondary source's rows take none.
            (
                row_secondary_condition(project_id, check_type),
                cast(null(), PG_UUID(as_uuid=True)),
            ),
            *[(_covers(c), literal(c.id, PG_UUID(as_uuid=True))) for c in found],
            else_=cast(null(), PG_UUID(as_uuid=True)),
        )
    else:
        chosen = cast(null(), PG_UUID(as_uuid=True))
    scope = [F.project_id == project_id, F.check_type == check_type]
    if not found:
        # Nothing applies: only rows that still record one change.
        scope.append(F.active_exception_id.is_not(None))
    desired = (
        select(
            F.id.label("finding_id"),
            F.active_exception_id.label("previous"),
            chosen.label("current"),
        )
        .where(*scope)
        .cte("desired")
    )
    statement = (
        update(F)
        .where(
            F.id == desired.c.finding_id,
            F.active_exception_id.is_distinct_from(desired.c.current),
        )
        .values(active_exception_id=desired.c.current)
        .returning(F.id, desired.c.previous, desired.c.current)
        .execution_options(synchronize_session=False)
    )
    rows = session.execute(statement).all()
    # The SLA pause follows the recorded exception (unit 2a-12), under the
    # same lock, so no read sees an exception without its pause.
    from services.security_finding_sla import log_pause_ends, refresh_pair

    log_pause_ends(
        refresh_pair(session, project_id, check_type, today=today), cause="exception_recompute"
    )
    return [
        ExceptionChange(
            finding_id=row[0],
            project_id=project_id,
            check_type=check_type,
            previous=row[1],
            current=row[2],
        )
        for row in sorted(rows, key=lambda r: str(r[0]))
    ]


def pairs_in_scope(session: Session, exception: FindingException) -> list[tuple[uuid.UUID, str]]:
    """Every pair whose findings the exception can cover.

    A path pattern without a gate can cover every gate of its project. A
    group rule reaches every project of its group and, with
    ``GROUP_CASCADE_ENABLED`` on, of the groups below it, archived ones
    included, so a revocation clears them too.
    """
    if exception.scope_kind == "group_rule":
        assert exception.group_id is not None and exception.check_type is not None
        projects = session.execute(
            select(Project.id)
            .join(Group, Group.id == Project.group_id)
            .where(reached_by(exception.group_id))
        ).scalars()
        return [(project_id, exception.check_type) for project_id in projects]
    assert exception.project_id is not None
    if exception.check_type is None:
        return [(exception.project_id, check_type) for check_type in CHECK_TYPE_VALUES]
    return [(exception.project_id, exception.check_type)]


def pairs_recording(session: Session, exception_id: uuid.UUID) -> list[tuple[uuid.UUID, str]]:
    """Pairs with a finding that records the exception now (a project that
    moved out of a group rule's tree is still cleared)."""
    rows = session.execute(
        select(F.project_id, F.check_type).where(F.active_exception_id == exception_id).distinct()
    ).all()
    return [(row[0], row[1]) for row in rows]


def pairs_reached(session: Session, exception: FindingException) -> list[tuple[uuid.UUID, str]]:
    """Every pair a change of the exception may write, in lock order."""
    return sorted(
        {*pairs_in_scope(session, exception), *pairs_recording(session, exception.id)},
        key=lambda pair: (str(pair[0]), pair[1]),
    )


def project_pairs(session: Session, project_id: uuid.UUID) -> list[tuple[uuid.UUID, str]]:
    """Every gate of one project, in lock order: what a restore recomputes."""
    return [(project_id, check_type) for check_type in sorted(CHECK_TYPE_VALUES)]


def refresh_project(
    session: Session, project_id: uuid.UUID, *, today: date, lock: PairLocker
) -> list[ExceptionChange]:
    """Recompute every gate of a project, each under its lock, in sorted order.

    For a project restored from the archive: its findings recorded nothing
    while it was archived, and the exceptions that cover them now are
    recorded at once rather than at the next upload or exception change.
    """
    changes: list[ExceptionChange] = []
    for pair_project, check_type in project_pairs(session, project_id):
        lock(session, pair_project, check_type)
        changes.extend(recompute_pair(session, pair_project, check_type, today=today))
    return changes


def refresh_exception(
    session: Session,
    exception: FindingException,
    *,
    today: date,
    lock: PairLocker,
    assume_active: Collection[uuid.UUID] = (),
    assume_inactive: Collection[uuid.UUID] = (),
) -> list[ExceptionChange]:
    """Recompute every pair the exception reaches, each under its lock, in
    sorted order (the order the 2a-09 writes take several locks in)."""
    pairs = pairs_reached(session, exception)
    changes: list[ExceptionChange] = []
    for project_id, check_type in pairs:
        lock(session, project_id, check_type)
        changes.extend(
            recompute_pair(
                session,
                project_id,
                check_type,
                today=today,
                assume_active=assume_active,
                assume_inactive=assume_inactive,
            )
        )
    return changes


def groups_of(session: Session, project_ids: Collection[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
    if not project_ids:
        return {}
    rows = session.execute(
        select(Project.id, Project.group_id).where(Project.id.in_(list(project_ids)))
    ).all()
    return {row[0]: row[1] for row in rows}


def _text(value: Any) -> Any:
    return str(value) if isinstance(value, uuid.UUID) else value


def audit_rows(
    changes: Sequence[ExceptionChange],
    *,
    groups: dict[uuid.UUID, uuid.UUID],
    actor_id: uuid.UUID | None,
    request_id: str | None,
    cause: str,
    exception_id: uuid.UUID | None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> list[dict[str, Any]]:
    """One audit row per changed finding (R13).

    ``cause`` says what moved it (``exception_approved``, ``exception_revoked``,
    ``exception_expired``, ``ingest``) and ``exception_id`` which exception,
    when one did.
    """
    rows: list[dict[str, Any]] = []
    for change in changes:
        diff = {
            "reason": REASON_APPLIED if change.current is not None else REASON_CLEARED,
            "cause": cause,
            "exception_id": exception_id,
            "check_type": change.check_type,
            **mask_sensitive_columns({"active_exception_id": change.current}),
            "previous": mask_sensitive_columns({"active_exception_id": change.previous}),
        }
        rows.append(
            {
                "id": uuid.uuid4(),
                "actor_user_id": actor_id,
                "group_id": groups.get(change.project_id),
                "action": "update",
                "target_table": "security_findings",
                "target_id": str(change.finding_id),
                "request_id": request_id,
                "ip": ip,
                "user_agent": user_agent,
                "diff": {
                    key: (
                        {k: _text(v) for k, v in value.items()}
                        if isinstance(value, dict)
                        else _text(value)
                    )
                    for key, value in diff.items()
                },
            }
        )
    return rows


__all__ = [
    "REASON_APPLIED",
    "REASON_CLEARED",
    "ExceptionChange",
    "PairLocker",
    "audit_rows",
    "candidates",
    "group_chain",
    "groups_of",
    "pairs_in_scope",
    "pairs_reached",
    "pairs_recording",
    "project_pairs",
    "recompute_pair",
    "refresh_exception",
    "refresh_project",
]
