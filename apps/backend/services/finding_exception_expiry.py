# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Ending approved exceptions whose last day has passed (stage 2a, unit 2a-11).

An exception applies through its ``expires_on`` (UTC). The daily sweep
(:mod:`tasks.security_finding_exception_expiry`) moves each approved one whose
day has passed to ``expired`` and takes it off the findings that recorded it;
a finding another exception still covers records that one instead
(:func:`services.finding_exception_apply.recompute_pair`). The finding's own
status was never changed by the exception, so it reads as that status again
(N5), and the requester, the approver and the Team Admins are told.

One transaction per exception, in the approval's lock order: the judgment
lock of every pair it reaches, sorted, then its row ``FOR UPDATE``. A lock wait
past :data:`WORKER_LOCK_TIMEOUT_SECONDS` or a deadlock leaves the exception for
the next run. A row that changed meanwhile (revoked, or no longer due) is left
alone. Audit (R13): the worker has no audit listener, so the exception's own
change and each finding's change get one explicit row each.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from sqlalchemy import func, insert, select, update
from sqlalchemy.orm import Session

from models import AuditLog, FindingException, Membership, Project, User
from models.auth import Group
from models.security_finding_vocab import EXCEPTION_ACTIVE_STATUS
from services import finding_exception_apply as apply_mod
from services import group_inheritance
from services.group_service import effective_role_at
from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL, _judgment_lock_params

X = FindingException

#: ``request_id`` of the audit rows written here.
AUDIT_REQUEST_ID = "security_finding_exception_expiry"

EXPIRED_STATUS = "expired"


@dataclass(frozen=True)
class Expired:
    """One exception the sweep ended, with what its notification needs."""

    exception_id: uuid.UUID
    group_id: uuid.UUID
    project_id: uuid.UUID | None
    name: str
    expires_on: date
    findings_changed: int
    recipients: tuple[uuid.UUID, ...] = field(default=())


def due_exception_ids(session: Session, today: date) -> list[uuid.UUID]:
    """Approved exceptions whose last day is before ``today``, oldest first."""
    rows = session.execute(
        select(X.id)
        .where(X.status == EXCEPTION_ACTIVE_STATUS, X.expires_on < today)
        .order_by(X.expires_on, X.id)
    ).scalars()
    return list(rows)


#: Longest wait for one judgment lock. An upload holds it while it is judged;
#: the sweep gives up on this exception and the next daily run takes it.
WORKER_LOCK_TIMEOUT_SECONDS = 30

#: ``lock_not_available`` and ``deadlock_detected``: leave the exception for
#: the next run.
BUSY_SQLSTATES = frozenset({"55P03", "40P01"})


def _worker_lock(session: Session, project_id: uuid.UUID, check_type: str) -> None:
    session.execute(
        select(func.set_config("lock_timeout", f"{WORKER_LOCK_TIMEOUT_SECONDS * 1000}ms", True))
    )
    session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))


def is_busy(exc: BaseException) -> bool:
    """A lock wait that ran out, or a deadlock PostgreSQL broke."""
    orig = getattr(exc, "orig", None)
    # psycopg2 (the worker's sync driver) names it pgcode, asyncpg sqlstate.
    code = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    return code in BUSY_SQLSTATES


def _owner(session: Session, row: FindingException) -> tuple[uuid.UUID, str]:
    """The deciding group and a name for the notification."""
    if row.project_id is not None:
        group_id, name = session.execute(
            select(Project.group_id, Project.name).where(Project.id == row.project_id)
        ).one()
        return group_id, name
    assert row.group_id is not None
    name = session.execute(select(Group.name).where(Group.id == row.group_id)).scalar_one()
    return row.group_id, name


def _exception_audit(row: FindingException, group_id: uuid.UUID, now: datetime) -> dict[str, Any]:
    return {
        "id": uuid.uuid4(),
        "actor_user_id": None,
        "group_id": group_id,
        "action": "update",
        "target_table": "finding_exceptions",
        "target_id": str(row.id),
        "request_id": AUDIT_REQUEST_ID,
        "diff": {
            "reason": "security_finding_exception_expired",
            "status": EXPIRED_STATUS,
            "expires_on": row.expires_on.isoformat(),
            "closed_at": now.isoformat(),
            "previous": {"status": EXCEPTION_ACTIVE_STATUS},
        },
    }


def _with_access(
    session: Session, user_ids: list[uuid.UUID], group_id: uuid.UUID
) -> list[uuid.UUID]:
    """Of ``user_ids``, the active people who can see the group now: a
    membership of it or, with the cascade, of a group above it. Someone who
    left the group is not told about its findings (N7)."""
    if not user_ids:
        return []
    path = group_inheritance.ancestors_sync(session, group_id)
    rows = session.execute(
        select(Membership.user_id, Membership.team_id, Membership.role)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.user_id.in_(user_ids),
            Membership.team_id.in_([group_id, *path]),
            User.is_active.is_(True),
            User.is_service_account.is_(False),
        )
    ).all()
    roles: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for user_id, team_id, role in rows:
        roles.setdefault(user_id, {})[team_id] = role
    return [
        user_id
        for user_id in user_ids
        if user_id in roles and effective_role_at(roles[user_id], path, group_id) is not None
    ]


def expire_one(
    session: Session, exception_id: uuid.UUID, *, today: date, now: datetime
) -> Expired | None:
    """End one exception if it is still approved and due. The caller commits."""
    current = session.execute(select(X).where(X.id == exception_id)).scalar_one_or_none()
    if current is None:
        return None
    # Every pair it reaches, sorted, before its row: the order of the API,
    # the ingest and a baseline source change (2a-11 S2, SF-1).
    reached = apply_mod.pairs_reached(session, current)
    for project_id, check_type in reached:
        _worker_lock(session, project_id, check_type)
    row = session.execute(
        select(X)
        .where(X.id == exception_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()
    if row.status != EXCEPTION_ACTIVE_STATUS or row.expires_on >= today:
        return None
    # A Core UPDATE, so a process where the API's audit listener is installed
    # does not record the change a second time next to the explicit row.
    session.execute(
        update(X)
        .where(X.id == row.id, X.status == EXCEPTION_ACTIVE_STATUS)
        .values(status=EXPIRED_STATUS, closed_at=now, closed_by_user_id=None, updated_at=now)
        .execution_options(synchronize_session=False)
    )
    group_id, name = _owner(session, row)
    changes = apply_mod.refresh_exception(session, row, today=today, lock=_worker_lock)
    audit = [
        _exception_audit(row, group_id, now),
        *(
            {k: v for k, v in r.items() if k not in ("ip", "user_agent")}
            for r in apply_mod.audit_rows(
                changes,
                groups=apply_mod.groups_of(session, {c.project_id for c in changes}),
                actor_id=None,
                request_id=AUDIT_REQUEST_ID,
                cause="exception_expired",
                exception_id=row.id,
            )
        ),
    ]
    session.execute(insert(AuditLog), audit)
    # Stage 4 (4-13): the gates read exceptions in force by date, so a
    # status posted while it released findings is computed again. A Core
    # UPDATE above, so the session listener does not see it.
    from services.gate_verdict_triggers import request_reevaluation_after_commit

    request_reevaluation_after_commit(
        session,
        {project_id for project_id, _check in reached}
        or ([row.project_id] if row.project_id is not None else None),
        cause="exception_expired",
    )
    from services.security_check_alerts import admins_sync

    named = [p for p in (row.requested_by_user_id, row.approver_user_id) if p is not None]
    people = [*_with_access(session, named, group_id), *admins_sync(session, group_id)]
    recipients = tuple(dict.fromkeys(people))
    return Expired(
        exception_id=row.id,
        group_id=group_id,
        project_id=row.project_id,
        name=name,
        expires_on=row.expires_on,
        findings_changed=sum(1 for c in changes if c.previous == row.id),
        recipients=recipients,
    )


__all__ = [
    "AUDIT_REQUEST_ID",
    "EXPIRED_STATUS",
    "Expired",
    "due_exception_ids",
    "expire_one",
]
