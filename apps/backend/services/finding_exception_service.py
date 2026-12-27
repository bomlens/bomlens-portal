# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding exceptions: ask, read, revoke (stage 2a, unit 2a-11).

An exception accepts the risk of findings until a date, with a reason and a
second person (plan D2-5, UI 9). Asking for one writes the exception
(``requested``) and its two-person approval request in one transaction; the
decision goes through the approval queue
(:mod:`services.finding_approval_service`), which applies an approval through
:func:`apply_approval` here. Revoking ends an approved exception early.
Expiry is the daily sweep's (:mod:`services.finding_exception_expiry`).
The people who can decide a request, and later its requester, are told in
the app (:mod:`services.finding_exception_notify`, unit 4-22a).

Who may do what:

* Ask: a developer of the project's group for one finding; a Team Admin for a
  wider scope (a project rule, a path pattern, a group rule). A wider scope is
  therefore agreed between two Team Admins, one finding between a developer
  and a Team Admin (D2-5, "a wider scope needs the stronger approval").
* Decide: a Team Admin of the group other than the requester (2a-07).
  ``approval_target_user_id`` names the one the requester asks; it has to be
  somebody who can decide.
* Revoke: a Team Admin of the group, or the person who asked for it.
* Read: a viewer of the project or the group.

Answer order, as in 2a-09: ``SECURITY_FINDING_STATES_ENABLED`` off (404);
the project or group not visible (404) or a role below the floor (403); the
finding or exception not there (404); the grade a scope or a revocation needs
(403); then the state: an archived project (409), the request itself (422),
an exception of the same scope already open (409), one that is not approved
(409).

Locks. Asking takes a transaction advisory lock on the scope, so two
identical requests cannot both pass the duplicate check. Revoking takes the
locks the approval takes, in its order (:func:`_lock_exception`): the
``(project_id, check_type)`` judgment lock first when the exception has one,
the exception row ``FOR UPDATE``, then the judgment lock of every pair the
exception reaches, in sorted order. The waits for the locks share one limit
(:func:`core.config.security_finding_api_lock_timeout_seconds`); the
calculation in between does not count. Out of time, the answer is 503 with
``Retry-After``. An approval also gives up, and changes nothing, once it has
held its locks for ``APPROVAL_HOLD_LIMIT_SECONDS``.

Audit. ``finding_exceptions`` and ``transition_approvals`` are audited by the
ORM listener: one row for the request, one per decision or revocation. Each
finding whose recorded exception changes gets one explicit row (R13), since
the listener skips ``security_findings``.

Secondary source (R14, 2a-13). A finding an SCA or container upload reported
while the gate is judged on the portal's own scan has no state, so an
exception of that one finding is refused when asked for and when approved
(409 ``secondary_source``). The rule is by the row (unit 2b-11): on a pair the
portal's own scan judges, the rows the portal has seen take exceptions. A
wider scope is accepted, and simply records nothing on the secondary rows
(:func:`services.finding_exception_apply.recompute_pair`).
"""

from __future__ import annotations

import base64
import binascii
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

import structlog
from sqlalchemy import func, insert, or_, select
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.audit import bind_audit_team, get_audit_context
from core.config import (
    security_finding_api_lock_timeout_seconds,
    security_finding_exception_max_days,
    security_finding_states_enabled,
)
from core.security import CurrentUser, _has_at_least
from models import (
    AuditLog,
    FindingException,
    Membership,
    Project,
    SecurityFinding,
    TransitionApproval,
    User,
)
from models.auth import Group
from models.security_finding_vocab import (
    EXCEPTION_ACTIVE_STATUS,
    EXCEPTION_WIDE_SCOPES,
)
from schemas.finding_exception import (
    FindingExceptionOut,
    FindingExceptionPage,
    GroupExceptionCreate,
    ProjectExceptionCreate,
)
from services import approval_core
from services import finding_exception_apply as apply_mod
from services.finding_exception_errors import (
    ExceptionAlreadyOpen,
    ExceptionExpiryInvalid,
    ExceptionInvalid,
    ExceptionNotApproved,
    ExceptionNotFound,
    ExceptionRevokeForbidden,
    ExceptionSecondarySource,
    ExceptionWideScopeForbidden,
    GroupNotVisible,
    GroupRoleInsufficient,
)
from services.finding_exception_notify import notify as notify_exception
from services.finding_exception_rules import (
    ExpiryOutOfRange,
    PathPatternInvalid,
    check_expiry,
    latest_expiry,
    normalize_path_pattern,
)
from services.group_inheritance import inherited_path, reached_by
from services.security_check_access import effective_project_role
from services.security_check_baseline_source import (
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_check_ingest_service import (
    _JUDGMENT_LOCK_SQL,
    ADVISORY_LOCK_CLASS,
    _judgment_lock_params,
)
from services.security_check_project_access import (
    EVIDENCE_MIN_ROLE,
    MANAGE_MIN_ROLE,
    VIEW_MIN_ROLE,
    ProjectAccess,
    authorize_project,
)
from services.security_check_project_errors import (
    FindingBusy,
    FindingNotInProject,
    FindingsProjectArchived,
    InvalidCursor,
    SecurityFindingsDisabled,
)

log = structlog.get_logger("services.finding_exception")

X = FindingException

#: Statuses in which an exception of the same scope blocks a new request.
OPEN_STATUSES: tuple[str, ...] = ("requested", EXCEPTION_ACTIVE_STATUS)

#: What an exception's approval request asks for (0106).
APPROVAL_TARGET_STATUS = "approved"

LIST_LIMIT_DEFAULT = 50
LIST_LIMIT_MAX = 100

#: ``lock_not_available`` (lock_timeout) and ``deadlock_detected``: the
#: approval core's set, so the exception paths and the approval queue answer
#: the same errors as busy.
BUSY_SQLSTATES = approval_core.BUSY_SQLSTATES

#: The table's copies of the duplicate and expiry rules (0108). A request that
#: races past the service's check meets these instead.
_OPEN_FINDING_INDEX = "uq_finding_exceptions_open_finding"
_EXPIRY_CHECK = "ck_finding_exceptions_expiry_after_request"


class LockBudgetSpent(Exception):
    """The request's time to wait for locks ran out before every pair was locked."""


class ApprovalTooWide(Exception):
    """An approval held its judgment locks too long and is taken back."""


#: How long an approval may keep judgment locks, from the first one it takes.
#: Shorter than the two minutes an upload waits for a lock, so that an upload of
#: a project the exception reaches usually only waits. Not a guarantee: it is
#: checked before each pair, and a pair that has begun is finished. A
#: revocation, a restore and the expiry have no such limit: refusing them would
#: leave an exception in force, or a project in the archive.
APPROVAL_HOLD_LIMIT_SECONDS = 90

#: ``session.info``: when :func:`lock_pairs_first` got its first lock.
_LOCKED_SINCE = "finding_exception_locked_since"


def utc_today() -> date:
    return datetime.now(tz=UTC).date()


# ---------------------------------------------------------------------------
# Access
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GroupAccess:
    group: Group
    role: str


def _enabled() -> None:
    if not security_finding_states_enabled():
        raise SecurityFindingsDisabled()


async def authorize_group(
    session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID, *, minimum_role: str
) -> GroupAccess:
    """The group, read the way a project's group is (the cascade and a super
    admin's reach included). 404 for a group the caller is not in."""
    group = await session.get(Group, group_id)
    role = None
    if group is not None:
        role = await effective_project_role(session, actor, group.id)
    if group is None or role is None:
        log.warning("finding_exception.group.not_visible", actor_id=str(actor.id))
        raise GroupNotVisible()
    if not _has_at_least(role, minimum_role):
        raise GroupRoleInsufficient(minimum_role)
    bind_audit_team(group.id)
    return GroupAccess(group=group, role=role)


async def _can_decide(session: AsyncSession, user_id: uuid.UUID, group_id: uuid.UUID) -> bool:
    """Whether the user is somebody the requester may name to decide: an active
    person whose own membership of the group is Team Admin (the bar of
    ``finding_approval_service.decide_approval``). A super admin can decide
    too, but is not offered as a named approver."""
    user = await session.get(User, user_id)
    if user is None or not user.is_active or user.is_service_account:
        return False
    role = (
        await session.execute(
            select(Membership.role).where(
                Membership.user_id == user_id, Membership.team_id == group_id
            )
        )
    ).scalar_one_or_none()
    return role == "group_admin"


async def secondary_finding(
    session: AsyncSession, project_id: uuid.UUID, finding_id: uuid.UUID | None
) -> bool:
    """Whether the finding belongs to the secondary source (R14, 2a-13), by
    the row (unit 2b-11): on a pair the portal's own scan judges, only a row
    an upload alone reported is; the portal's own rows take exceptions."""
    if finding_id is None:
        return False
    return bool(
        (
            await session.execute(
                select(row_secondary_condition(project_id)).where(
                    SecurityFinding.id == finding_id, SecurityFinding.project_id == project_id
                )
            )
        ).scalar()
    )


# ---------------------------------------------------------------------------
# Locks
# ---------------------------------------------------------------------------


def _deadline() -> float:
    return time.monotonic() + security_finding_api_lock_timeout_seconds()


def deadline_locker(deadline: float) -> apply_mod.PairLocker:
    """A pair locker that shares the time left until ``deadline`` between the
    locks it takes. Only the time spent on taking them counts, not what the
    caller calculates in between: a change that reaches many findings or
    projects may take longer than a person should wait for a lock."""
    left = deadline - time.monotonic()

    def lock(session: Session, project_id: uuid.UUID, check_type: str) -> None:
        nonlocal left
        left_ms = int(left * 1000)
        if left_ms <= 0:
            raise LockBudgetSpent()
        session.execute(select(func.set_config("lock_timeout", f"{left_ms}ms", True)))
        started = time.monotonic()
        session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))
        left -= time.monotonic() - started

    return lock


#: A lock wait that ran out, or a deadlock PostgreSQL broke by failing this
#: transaction: both mean "busy, try again" to the caller.
_is_lock_timeout = approval_core.is_lock_busy


async def _set_lock_budget(session: AsyncSession, deadline: float) -> None:
    left_ms = int((deadline - time.monotonic()) * 1000)
    if left_ms <= 0:
        raise LockBudgetSpent()
    await session.execute(select(func.set_config("lock_timeout", f"{left_ms}ms", True)))


async def lock_pairs_first(
    session: AsyncSession, exception_id: uuid.UUID, deadline: float
) -> None:
    """Every judgment lock a change of the exception takes, in sorted order,
    before any row lock: the order of the ingest and of a baseline source
    change (judgment lock, then the project row), so neither waits on this
    request in the opposite order. One pair for an exception with one gate,
    several for a path pattern over every gate or a group rule."""
    exception = (await session.execute(select(X).where(X.id == exception_id))).scalar_one()
    pairs = await session.run_sync(lambda sync: apply_mod.pairs_reached(sync, exception))
    session.info.pop(_LOCKED_SINCE, None)
    for project_id, check_type in pairs:
        await _set_lock_budget(session, deadline)
        await session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))
        session.info.setdefault(_LOCKED_SINCE, time.monotonic())


async def _lock_exception(
    session: AsyncSession, exception_id: uuid.UUID, deadline: float
) -> FindingException:
    """The approval's order: the exception's judgment locks, then its row
    ``FOR UPDATE``, read fresh."""
    await lock_pairs_first(session, exception_id, deadline)
    await _set_lock_budget(session, deadline)
    return (
        await session.execute(
            select(X)
            .where(X.id == exception_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


# ---------------------------------------------------------------------------
# Applying a change to the findings
# ---------------------------------------------------------------------------


def _refresh_sync(
    session: Session,
    exception: FindingException,
    *,
    today: date,
    deadline: float,
    actor_id: uuid.UUID | None,
    cause: str,
    assume_active: Sequence[uuid.UUID] = (),
    hold_until: float | None = None,
) -> int:
    ctx = get_audit_context()
    take = deadline_locker(deadline)

    def lock(session: Session, project_id: uuid.UUID, check_type: str) -> None:
        if hold_until is not None and time.monotonic() >= hold_until:
            raise ApprovalTooWide()
        take(session, project_id, check_type)

    with session.no_autoflush:
        changes = apply_mod.refresh_exception(
            session,
            exception,
            today=today,
            lock=lock,
            assume_active=assume_active,
        )
        rows = apply_mod.audit_rows(
            changes,
            groups=apply_mod.groups_of(session, {c.project_id for c in changes}),
            actor_id=actor_id,
            request_id=ctx.get("request_id"),
            ip=ctx.get("ip"),
            user_agent=ctx.get("user_agent"),
            cause=cause,
            exception_id=exception.id,
        )
        if rows:
            session.execute(insert(AuditLog), rows)
    return len(changes)


async def apply_approval(
    session: AsyncSession, exception: FindingException, *, actor_id: uuid.UUID
) -> int:
    """Record a just-approved exception on the findings it covers.

    Called by the approval path with the exception's new status set but not
    flushed, so the approval and the exception each write one audit row when
    the caller flushes. Raises :class:`LockBudgetSpent` or a lock timeout
    (``DBAPIError``) when an upload holds a pair too long, and
    :class:`ApprovalTooWide` when the locks have been held for
    ``APPROVAL_HOLD_LIMIT_SECONDS`` with pairs left; the caller rolls back.
    """
    deadline = _deadline()
    since = session.info.get(_LOCKED_SINCE, time.monotonic())
    exception_id = exception.id
    return await session.run_sync(
        lambda sync: _refresh_sync(
            sync,
            exception,
            today=utc_today(),
            deadline=deadline,
            actor_id=actor_id,
            cause="exception_approved",
            assume_active=[exception_id],
            hold_until=since + APPROVAL_HOLD_LIMIT_SECONDS,
        )
    )


async def lock_project_pairs(session: AsyncSession, project_id: uuid.UUID) -> None:
    """Every judgment lock of the project, in sorted order, for a restore to
    take before it locks the project row: the order of the ingest and of a
    verdict write. Raises as :func:`refresh_restored_project` does. Nothing
    while ``SECURITY_FINDING_STATES_ENABLED`` is off."""
    if not security_finding_states_enabled():
        return
    lock = deadline_locker(_deadline())

    def run(sync: Session) -> None:
        for pair_project, check_type in apply_mod.project_pairs(sync, project_id):
            lock(sync, pair_project, check_type)

    await session.run_sync(run)


async def refresh_restored_project(
    session: AsyncSession, project_id: uuid.UUID, *, actor_id: uuid.UUID | None
) -> int:
    """Record the exceptions that cover a restored project's findings now.

    For the path that brings a project back from the archive, inside its
    transaction and before it commits: archived findings record nothing
    (N6), so without this they would stay uncovered until the next upload or
    exception change. Takes each gate's judgment lock in sorted order; only
    the waits count against the limit, and a lock that does not come in time raises
    :class:`LockBudgetSpent` or a lock timeout for the caller to answer 503.
    Writes one audit row per changed finding. Nothing while
    ``SECURITY_FINDING_STATES_ENABLED`` is off.
    """
    if not security_finding_states_enabled():
        return 0
    deadline = _deadline()
    ctx = get_audit_context()

    def run(sync: Session) -> int:
        changes = apply_mod.refresh_project(
            sync, project_id, today=utc_today(), lock=deadline_locker(deadline)
        )
        rows = apply_mod.audit_rows(
            changes,
            groups=apply_mod.groups_of(sync, {project_id}),
            actor_id=actor_id,
            request_id=ctx.get("request_id"),
            ip=ctx.get("ip"),
            user_agent=ctx.get("user_agent"),
            cause="project_restored",
            exception_id=None,
        )
        if rows:
            sync.execute(insert(AuditLog), rows)
        return len(changes)

    return await session.run_sync(run)


def approval_expiry_problem(exception: FindingException) -> str | None:
    """Why an exception may not be approved under today's cap, or None.

    The cap counts from the day it was asked for; lowering
    ``SECURITY_FINDING_EXCEPTION_MAX_DAYS`` while a request waits makes a
    request that no longer fits unapprovable rather than approved past it.
    The lower bound is the request's alone: a request may be approved on its
    last day (the approval path refuses one whose day has passed).
    """
    cap_days = security_finding_exception_max_days()
    asked_on = exception.requested_at.astimezone(UTC).date()
    if exception.expires_on > latest_expiry(asked_on, cap_days):
        return f"this exception ends later than the {cap_days} days an exception may last"
    return None


# ---------------------------------------------------------------------------
# Asking for one
# ---------------------------------------------------------------------------


def _scope_key(row: FindingException) -> str:
    parts = [
        row.scope_kind,
        str(row.project_id or ""),
        str(row.group_id or ""),
        str(row.security_finding_id or ""),
        row.check_type or "",
        row.rule_id or "",
        row.path_pattern or "",
    ]
    return "finding_exception:" + "\x1f".join(parts)


async def _open_duplicate(session: AsyncSession, row: FindingException) -> uuid.UUID | None:
    same = [
        X.scope_kind == row.scope_kind,
        X.status.in_(OPEN_STATUSES),
        X.project_id.is_not_distinct_from(row.project_id),
        X.group_id.is_not_distinct_from(row.group_id),
        X.security_finding_id.is_not_distinct_from(row.security_finding_id),
        X.check_type.is_not_distinct_from(row.check_type),
        X.rule_id.is_not_distinct_from(row.rule_id),
        X.path_pattern.is_not_distinct_from(row.path_pattern),
    ]
    found = (await session.execute(select(X.id).where(*same).limit(1))).scalar_one_or_none()
    return found


def _check_expiry(expires_on: date) -> None:
    try:
        check_expiry(expires_on, today=utc_today(), cap_days=security_finding_exception_max_days())
    except ExpiryOutOfRange as exc:
        raise ExceptionExpiryInvalid(
            str(exc), reason=exc.reason, latest_allowed=exc.latest_allowed
        ) from exc


async def _check_target(
    session: AsyncSession, actor: CurrentUser, target: uuid.UUID | None, group_id: uuid.UUID
) -> None:
    if target is None:
        return
    if target == actor.id:
        raise ExceptionInvalid(
            "you cannot ask yourself to approve your own exception",
            reason="approval_target_is_requester",
        )
    if not await _can_decide(session, target, group_id):
        raise ExceptionInvalid(
            "the approver you named cannot decide exceptions of this group",
            reason="approval_target_ineligible",
        )


def _violated_constraint(exc: IntegrityError) -> str | None:
    """The constraint an integrity error names, read from the driver error.

    asyncpg puts ``constraint_name`` on its own exception, which SQLAlchemy
    keeps as the cause of ``exc.orig``; psycopg puts it on ``orig.diag``.
    """
    current: BaseException | None = exc
    for _ in range(10):
        if current is None:
            break
        name = getattr(current, "constraint_name", None) or getattr(
            getattr(current, "diag", None), "constraint_name", None
        )
        if isinstance(name, str):
            return name
        nxt = getattr(current, "orig", None)
        current = nxt if isinstance(nxt, BaseException) else current.__cause__
    return None


async def _insert(
    session: AsyncSession,
    actor: CurrentUser,
    row: FindingException,
    *,
    group_id: uuid.UUID,
) -> tuple[FindingException, TransitionApproval]:
    """Insert the exception and its approval request under the scope lock."""
    try:
        await session.execute(select(func.set_config("lock_timeout", f"{_lock_ms()}ms", True)))
        await session.execute(
            select(func.pg_advisory_xact_lock(ADVISORY_LOCK_CLASS, func.hashtext(_scope_key(row))))
        )
        duplicate = await _open_duplicate(session, row)
        if duplicate is not None:
            raise ExceptionAlreadyOpen(str(duplicate))
        bind_audit_team(group_id)
        session.add(row)
        await session.flush()
        approval = TransitionApproval(
            team_id=group_id,
            exception_id=row.id,
            target_status=APPROVAL_TARGET_STATUS,
            justification=row.justification,
            requested_by_user_id=actor.id,
            state="pending",
        )
        session.add(approval)
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        constraint = _violated_constraint(exc)
        if constraint == _OPEN_FINDING_INDEX:
            # Another request for the finding committed between our check and
            # our insert; answer as the check would have.
            # Always the 409, with the winner's id when it can still be read.
            raced = await _open_duplicate(session, row)
            raise ExceptionAlreadyOpen(str(raced) if raced is not None else None) from exc
        elif constraint == _EXPIRY_CHECK:
            # The service's day is the app clock's, requested_at the
            # database's; around midnight UTC they can differ by one day.
            raise ExceptionExpiryInvalid(
                "an exception has to end after the day it is asked for",
                reason="expiry_not_after_today",
                latest_allowed=latest_expiry(utc_today(), security_finding_exception_max_days()),
            ) from exc
        raise
    except DBAPIError as exc:
        await session.rollback()
        if _is_lock_timeout(exc):
            raise FindingBusy() from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(row)
    await session.refresh(approval)
    log.info(
        "finding_exception.requested",
        exception_id=str(row.id),
        scope_kind=row.scope_kind,
        group_id=str(group_id),
    )
    return row, approval


def _lock_ms() -> int:
    return security_finding_api_lock_timeout_seconds() * 1000


async def create_project_exception(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    body: ProjectExceptionCreate,
) -> FindingExceptionOut:
    _enabled()
    access = await authorize_project(session, actor, project_id, minimum_role=EVIDENCE_MIN_ROLE)
    project = access.project
    check_type: str | None = body.check_type
    if body.scope_kind == "finding":
        if body.security_finding_id is None:
            raise ExceptionInvalid("a finding exception names the finding", reason="scope_fields")
        finding_type = (
            await session.execute(
                select(SecurityFinding.check_type).where(
                    SecurityFinding.id == body.security_finding_id,
                    SecurityFinding.project_id == project.id,
                    ~portal_observation_condition(project.id),
                )
            )
        ).scalar_one_or_none()
        if finding_type is None:
            raise FindingNotInProject()
        check_type = finding_type
    if body.scope_kind in EXCEPTION_WIDE_SCOPES and not _has_at_least(access.role, MANAGE_MIN_ROLE):
        raise ExceptionWideScopeForbidden()
    if project.archived_at is not None:
        raise FindingsProjectArchived()
    if body.scope_kind == "finding" and await secondary_finding(
        session, project.id, body.security_finding_id
    ):
        raise ExceptionSecondarySource()
    pattern = _check_project_fields(body)
    _check_expiry(body.expires_on)
    await _check_target(session, actor, body.approval_target_user_id, project.group_id)
    row = FindingException(
        project_id=project.id,
        scope_kind=body.scope_kind,
        security_finding_id=body.security_finding_id if body.scope_kind == "finding" else None,
        check_type=check_type,
        rule_id=body.rule_id if body.scope_kind != "finding" else None,
        path_pattern=pattern,
        justification=body.justification.strip(),
        decision_kind=body.decision_kind,
        requested_by_user_id=actor.id,
        approval_target_user_id=body.approval_target_user_id,
        expires_on=body.expires_on,
        pauses_sla=body.pauses_sla,
    )
    row, approval = await _insert(session, actor, row, group_id=project.group_id)
    await notify_exception(session, row.id, "requested")
    subject = (await _subjects(session, [row.security_finding_id])).get(
        row.security_finding_id  # type: ignore[arg-type]
    )
    return _out(row, group_id=project.group_id, approval_id=approval.id, covered=0, subject=subject)


def _check_project_fields(body: ProjectExceptionCreate) -> str | None:
    """The fields each project scope takes; returns the stored pattern."""
    if body.scope_kind == "finding":
        if body.check_type is not None or body.rule_id is not None or body.path_pattern:
            raise ExceptionInvalid(
                "a finding exception takes the finding only; its gate and rule are the finding's",
                reason="scope_fields",
            )
        return None
    if body.security_finding_id is not None:
        raise ExceptionInvalid("only a finding exception names a finding", reason="scope_fields")
    if body.scope_kind == "project_rule":
        if body.check_type is None or body.rule_id is None or body.path_pattern is not None:
            raise ExceptionInvalid(
                "a project rule exception takes check_type and rule_id", reason="scope_fields"
            )
        return None
    if body.path_pattern is None:
        raise ExceptionInvalid("a path pattern exception takes path_pattern", reason="scope_fields")
    if body.rule_id is not None and body.check_type is None:
        raise ExceptionInvalid(
            "a rule in a path pattern exception needs its check_type", reason="scope_fields"
        )
    try:
        return normalize_path_pattern(body.path_pattern)
    except PathPatternInvalid as exc:
        raise ExceptionInvalid(str(exc), reason=exc.reason) from exc


async def create_group_exception(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID,
    body: GroupExceptionCreate,
) -> FindingExceptionOut:
    _enabled()
    access = await authorize_group(session, actor, group_id, minimum_role=MANAGE_MIN_ROLE)
    _check_expiry(body.expires_on)
    await _check_target(session, actor, body.approval_target_user_id, access.group.id)
    row = FindingException(
        group_id=access.group.id,
        scope_kind="group_rule",
        check_type=body.check_type,
        rule_id=body.rule_id,
        justification=body.justification.strip(),
        decision_kind=body.decision_kind,
        requested_by_user_id=actor.id,
        approval_target_user_id=body.approval_target_user_id,
        expires_on=body.expires_on,
        pauses_sla=body.pauses_sla,
    )
    row, approval = await _insert(session, actor, row, group_id=access.group.id)
    await notify_exception(session, row.id, "requested")
    return _out(row, group_id=access.group.id, approval_id=approval.id, covered=0)


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Subject:
    """What the finding of a `finding` scope exception is, for the screens."""

    ref: str | None
    package_purl: str | None
    location: str | None


async def _subjects(
    session: AsyncSession, finding_ids: Sequence[uuid.UUID | None]
) -> dict[uuid.UUID, _Subject]:
    """The advisory or rule, package and location of these findings, in one read."""
    wanted = {finding_id for finding_id in finding_ids if finding_id is not None}
    if not wanted:
        return {}
    rows = await session.execute(
        select(
            SecurityFinding.id,
            func.coalesce(SecurityFinding.vulnerability_ref, SecurityFinding.rule_id),
            SecurityFinding.package_purl,
            SecurityFinding.location_uri,
        ).where(SecurityFinding.id.in_(wanted))
    )
    return {row[0]: _Subject(row[1], row[2], row[3]) for row in rows.all()}


def _out(
    row: FindingException,
    *,
    group_id: uuid.UUID,
    approval_id: uuid.UUID | None,
    covered: int,
    inherited: bool = False,
    subject: _Subject | None = None,
) -> FindingExceptionOut:
    return FindingExceptionOut(
        id=row.id,
        scope_kind=row.scope_kind,  # type: ignore[arg-type]
        project_id=row.project_id,
        group_id=group_id,
        security_finding_id=row.security_finding_id,
        check_type=row.check_type,  # type: ignore[arg-type]
        rule_id=row.rule_id,
        path_pattern=row.path_pattern,
        justification=row.justification,
        decision_kind=row.decision_kind,  # type: ignore[arg-type]
        requested_by_user_id=row.requested_by_user_id,
        approval_target_user_id=row.approval_target_user_id,
        approver_user_id=row.approver_user_id,
        requested_at=row.requested_at,
        approved_at=row.approved_at,
        expires_on=row.expires_on,
        status=row.status,  # type: ignore[arg-type]
        reject_reason=row.reject_reason,
        revoke_reason=row.revoke_reason,
        closed_at=row.closed_at,
        closed_by_user_id=row.closed_by_user_id,
        pauses_sla=row.pauses_sla,
        approval_id=approval_id,
        covered_finding_count=covered,
        inherited=inherited,
        subject_ref=subject.ref if subject else None,
        subject_package_purl=subject.package_purl if subject else None,
        subject_location=subject.location if subject else None,
    )


def _approval_id_column() -> Any:
    return (
        select(TransitionApproval.id)
        .where(TransitionApproval.exception_id == X.id)
        .order_by(TransitionApproval.created_at.desc(), TransitionApproval.id.desc())
        .limit(1)
        .correlate(X)
        .scalar_subquery()
    )


def _covered_column(
    project_id: uuid.UUID | None, group_id: uuid.UUID | None = None
) -> Any:
    """Findings that record the exception now: in one project, or in the
    projects a group's rules reach (its own and, with the cascade, those below
    it), never beyond what the caller asked about."""
    where = [SecurityFinding.active_exception_id == X.id]
    stmt = select(func.count(SecurityFinding.id))
    if project_id is not None:
        where.append(SecurityFinding.project_id == project_id)
    if group_id is not None:
        stmt = stmt.join(Project, Project.id == SecurityFinding.project_id).join(
            Group, Group.id == Project.group_id
        )
        where.append(reached_by(group_id))
    return stmt.where(*where).correlate(X).scalar_subquery()


async def _chain_of_group(session: AsyncSession, group: Group) -> list[uuid.UUID]:
    """The group and the ancestors whose group rules reach it (none with
    ``GROUP_CASCADE_ENABLED`` off)."""
    return [group.id, *inherited_path(group.path)]


def _encode_cursor(requested_at: datetime, row_id: uuid.UUID) -> str:
    raw = f"{requested_at.isoformat()}|{row_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        stamp, row_id = base64.urlsafe_b64decode(padded.encode()).decode().split("|", 1)
        return datetime.fromisoformat(stamp), uuid.UUID(row_id)
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise InvalidCursor() from exc


async def _page(
    session: AsyncSession,
    *,
    visible: Any,
    owner_group: Any,
    covered: Any,
    own: Any,
    statuses: Sequence[str],
    limit: int,
    cursor: str | None,
    security_finding_id: uuid.UUID | None = None,
) -> FindingExceptionPage:
    stmt = select(X, _approval_id_column(), covered, owner_group, own).where(
        visible
    )
    if statuses:
        stmt = stmt.where(X.status.in_(list(statuses)))
    if security_finding_id is not None:
        stmt = stmt.where(X.security_finding_id == security_finding_id)
    if cursor is not None:
        stamp, row_id = _decode_cursor(cursor)
        stmt = stmt.where(or_(X.requested_at < stamp, (X.requested_at == stamp) & (X.id < row_id)))
    stmt = stmt.order_by(X.requested_at.desc(), X.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).all()
    subjects = await _subjects(session, [row[0].security_finding_id for row in rows[:limit]])
    items = [
        _out(
            row[0],
            group_id=row[3],
            approval_id=row[1],
            covered=int(row[2] or 0),
            inherited=not row[4],
            subject=subjects.get(row[0].security_finding_id),
        )
        for row in rows[:limit]
    ]
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1][0]
        next_cursor = _encode_cursor(last.requested_at, last.id)
    return FindingExceptionPage(items=items, next_cursor=next_cursor)


async def _project_chain(session: AsyncSession, project: Project) -> list[uuid.UUID]:
    group = await session.get(Group, project.group_id)
    assert group is not None
    return await _chain_of_group(session, group)


def _project_visible(project_id: uuid.UUID, chain: list[uuid.UUID]) -> Any:
    return or_(
        X.project_id == project_id,
        (X.scope_kind == "group_rule") & X.group_id.in_(chain),
    )


async def list_project_exceptions(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    statuses: Sequence[str],
    limit: int,
    cursor: str | None,
    security_finding_id: uuid.UUID | None = None,
) -> FindingExceptionPage:
    _enabled()
    access = await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
    chain = await _project_chain(session, access.project)
    own = X.project_id == project_id
    owner = func.coalesce(X.group_id, access.project.group_id)
    return await _page(
        session,
        visible=_project_visible(project_id, chain),
        owner_group=owner,
        covered=_covered_column(project_id),
        own=own,
        statuses=statuses,
        limit=limit,
        cursor=cursor,
        security_finding_id=security_finding_id,
    )


async def _one(
    session: AsyncSession, visible: Any, owner_group: Any, covered: Any, own: Any
) -> FindingExceptionOut:
    row = (
        await session.execute(
            select(X, _approval_id_column(), covered, owner_group, own).where(
                visible
            )
        )
    ).first()
    if row is None:
        raise ExceptionNotFound()
    subjects = await _subjects(session, [row[0].security_finding_id])
    return _out(
        row[0],
        group_id=row[3],
        approval_id=row[1],
        covered=int(row[2] or 0),
        inherited=not row[4],
        subject=subjects.get(row[0].security_finding_id),
    )


async def get_project_exception(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, exception_id: uuid.UUID
) -> FindingExceptionOut:
    _enabled()
    access = await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
    chain = await _project_chain(session, access.project)
    return await _one(
        session,
        (X.id == exception_id) & _project_visible(project_id, chain),
        func.coalesce(X.group_id, access.project.group_id),
        _covered_column(project_id),
        X.project_id == project_id,
    )


async def list_group_exceptions(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID,
    *,
    statuses: Sequence[str],
    limit: int,
    cursor: str | None,
) -> FindingExceptionPage:
    _enabled()
    access = await authorize_group(session, actor, group_id, minimum_role=VIEW_MIN_ROLE)
    chain = await _chain_of_group(session, access.group)
    return await _page(
        session,
        visible=(X.scope_kind == "group_rule") & X.group_id.in_(chain),
        owner_group=X.group_id,
        covered=_covered_column(None, access.group.id),
        own=X.group_id == access.group.id,
        statuses=statuses,
        limit=limit,
        cursor=cursor,
    )


async def get_group_exception(
    session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID, exception_id: uuid.UUID
) -> FindingExceptionOut:
    _enabled()
    access = await authorize_group(session, actor, group_id, minimum_role=VIEW_MIN_ROLE)
    chain = await _chain_of_group(session, access.group)
    return await _one(
        session,
        (X.id == exception_id) & (X.scope_kind == "group_rule") & X.group_id.in_(chain),
        X.group_id,
        _covered_column(None, access.group.id),
        X.group_id == access.group.id,
    )


# ---------------------------------------------------------------------------
# Revoking
# ---------------------------------------------------------------------------


async def _revoke(
    session: AsyncSession,
    actor: CurrentUser,
    exception_id: uuid.UUID,
    *,
    is_group_admin: bool,
    group_id: uuid.UUID,
    reason: str,
    recheck: Any,
) -> FindingException:
    """Shared tail of both revocations, after the 404 and 403 checks."""
    head = (
        await session.execute(select(X.requested_by_user_id).where(X.id == exception_id))
    ).scalar_one()
    if not is_group_admin and head != actor.id:
        raise ExceptionRevokeForbidden()
    deadline = _deadline()
    try:
        exception = await _lock_exception(session, exception_id, deadline)
        group_id = await recheck()
        if exception.status != EXCEPTION_ACTIVE_STATUS:
            raise ExceptionNotApproved(exception.status)
        now = datetime.now(tz=UTC)
        exception.status = "revoked"
        exception.revoke_reason = reason.strip()
        exception.closed_at = now
        exception.closed_by_user_id = actor.id
        bind_audit_team(group_id)
        await session.flush()
        changed = await session.run_sync(
            lambda sync: _refresh_sync(
                sync,
                exception,
                today=utc_today(),
                deadline=deadline,
                actor_id=actor.id,
                cause="exception_revoked",
            )
        )
    except LockBudgetSpent as exc:
        await session.rollback()
        raise FindingBusy() from exc
    except DBAPIError as exc:
        await session.rollback()
        if _is_lock_timeout(exc):
            raise FindingBusy() from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(exception)
    log.info(
        "finding_exception.revoked",
        exception_id=str(exception_id),
        findings_changed=changed,
    )
    return exception


async def revoke_project_exception(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    exception_id: uuid.UUID,
    *,
    reason: str,
) -> FindingExceptionOut:
    _enabled()
    access = await authorize_project(session, actor, project_id, minimum_role=EVIDENCE_MIN_ROLE)
    found = (
        await session.execute(select(X.id).where(X.id == exception_id, X.project_id == project_id))
    ).scalar_one_or_none()
    if found is None:
        raise ExceptionNotFound()
    async def recheck() -> uuid.UUID:
        # The project row FOR SHARE: a move or an archive waits for us.
        group_id, archived_at = (
            await session.execute(
                select(Project.group_id, Project.archived_at)
                .where(Project.id == project_id)
                .with_for_update(read=True)
            )
        ).one()
        if group_id != access.project.group_id:
            session.expire(access.project)
            fresh = await authorize_project(
                session, actor, project_id, minimum_role=EVIDENCE_MIN_ROLE
            )
            await _assert_revoker(session, actor, exception_id, fresh)
        if archived_at is not None:
            raise FindingsProjectArchived()
        assert isinstance(group_id, uuid.UUID)
        return group_id

    row = await _revoke(
        session,
        actor,
        exception_id,
        is_group_admin=_has_at_least(access.role, MANAGE_MIN_ROLE),
        group_id=access.project.group_id,
        reason=reason,
        recheck=recheck,
    )
    return await get_project_exception(session, actor, project_id, row.id)


async def _assert_revoker(
    session: AsyncSession, actor: CurrentUser, exception_id: uuid.UUID, access: ProjectAccess
) -> None:
    if _has_at_least(access.role, MANAGE_MIN_ROLE):
        return
    requester = (
        await session.execute(select(X.requested_by_user_id).where(X.id == exception_id))
    ).scalar_one()
    if requester != actor.id:
        raise ExceptionRevokeForbidden()


async def revoke_group_exception(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID,
    exception_id: uuid.UUID,
    *,
    reason: str,
) -> FindingExceptionOut:
    _enabled()
    access = await authorize_group(session, actor, group_id, minimum_role=EVIDENCE_MIN_ROLE)
    found = (
        await session.execute(
            select(X.id).where(
                X.id == exception_id, X.scope_kind == "group_rule", X.group_id == group_id
            )
        )
    ).scalar_one_or_none()
    if found is None:
        raise ExceptionNotFound()

    async def recheck() -> uuid.UUID:
        return group_id

    row = await _revoke(
        session,
        actor,
        exception_id,
        is_group_admin=_has_at_least(access.role, MANAGE_MIN_ROLE),
        group_id=group_id,
        reason=reason,
        recheck=recheck,
    )
    return await get_group_exception(session, actor, group_id, row.id)


__all__ = [
    "APPROVAL_TARGET_STATUS",
    "LIST_LIMIT_DEFAULT",
    "LIST_LIMIT_MAX",
    "OPEN_STATUSES",
    "LockBudgetSpent",
    "apply_approval",
    "approval_expiry_problem",
    "authorize_group",
    "create_group_exception",
    "create_project_exception",
    "deadline_locker",
    "get_group_exception",
    "get_project_exception",
    "list_group_exceptions",
    "list_project_exceptions",
    "lock_project_pairs",
    "refresh_restored_project",
    "revoke_group_exception",
    "revoke_project_exception",
    "utc_today",
]
