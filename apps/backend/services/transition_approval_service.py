# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Requesting and deciding a status change that one person may not make alone.

The rule the whole module exists for is that the requester and the approver are
different people. Without that, a policy naming a status only adds a step: the
same person clicks request and then approve, the record gains a second row, and
nothing has been reviewed. The check is on the user id rather than the grade,
because two team administrators reviewing each other is the arrangement this is
meant to support and a single administrator reviewing themselves is not.

Which statuses need this comes from the gate policy, and an organization that
names none keeps today's behaviour: the transition happens directly and no row
is written here.

Stage 2b (units 2b-08c, 2b-17): an SCA or container finding's verdict lives
on its identity row, so a request on one names that row (the
``security_finding`` kind) and is decided through
:mod:`services.finding_approval_service`. A request may still be opened with
the scan finding row's id (``finding_id``, the API's input since before the
finding layer): :func:`request_transition` takes the pair's judgment lock,
resolves the row to the identity row it links to, checks the request from
the person's verdict, ``coalesce(verdict_status, 'new')``, and stores it on
the identity row. Requests on scan rows themselves ended with migration 0117.

The role is the caller's role on the finding's own group, cascade-aware
(:func:`services.security_check_access.effective_project_role`), not the
principal's role map. A lock wait that runs out, or a deadlock, answers
:class:`ApprovalSubjectBusy` (503 with ``Retry-After``).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass

import structlog
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.authz import assert_team_access
from core.security import CurrentUser, _has_at_least
from models import (
    Project,
    Scan,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from services.gate_policy_service import statuses_requiring_approval
from services.sca_verdict import LockedPair
from services.security_check_access import effective_project_role
from services.security_finding_transition import GATE_FORBIDDEN_TARGETS, TransitionInvalid
from services.vulnerability_service import (
    VulnerabilityBusy,
    VulnerabilityNotFound,
    _assert_can_transition,
    _assert_grade,
    _assert_justification_sufficient,
    _has_team_admin,
    _verdict_write,
)

log = structlog.get_logger("services.transition_approval")


class TransitionApprovalError(Exception):
    """Base for the failures the router renders as Problem Details."""


class ApprovalNotFound(TransitionApprovalError):
    """No such request, or it is not the caller's to see."""


class ApprovalForbidden(TransitionApprovalError):
    """The caller may not take this action on this request."""


class ApprovalSelfDecision(ApprovalForbidden):
    """The requester tried to decide their own request.

    Its own class because the answer to it is a different sentence: the caller
    is not lacking a grade, they are the wrong person, and telling them to ask
    someone else is more useful than telling them they lack permission.
    """


class ApprovalNotRequired(TransitionApprovalError):
    """The policy does not ask for a second person on this status.

    A request nobody is obliged to answer is worse than no request: it sits in
    a queue implying a control that was never configured. The caller is told to
    make the change directly instead.
    """


class ApprovalAlreadyOpen(TransitionApprovalError):
    """A request for this finding is already waiting for a decision."""


def already_open(subject: str) -> ApprovalAlreadyOpen:
    """The refusal of a second request, naming the subject as the caller
    sent it (``"finding <id>"``, ``"security finding <id>"``): every path that
    finds a request waiting says the same sentence about the id the caller
    knows, not about the row the request happens to be stored on."""
    return ApprovalAlreadyOpen(f"{subject} already has a request waiting for a decision")


class ApprovalAlreadyDecided(TransitionApprovalError):
    """The request has been decided; decisions are not revisited in place."""


class ApprovalSubjectBusy(TransitionApprovalError):
    """The judgment lock was not free in time; an upload or a scan save of the
    subject's pair is being judged (503 with ``Retry-After``)."""


#: Postgres SQLSTATE for a unique violation.
_UNIQUE_VIOLATION = "23505"
_OPEN_REQUEST_INDEX = "uq_transition_approvals_open"


def _is_open_request_conflict(exc: IntegrityError) -> bool:
    """Whether this really is a second request on a finding that has one open.

    Matched on the SQLSTATE and the index name rather than on the exception
    type, because every foreign-key and check violation on this table arrives
    as the same class and only one of them means what the caller is told.
    """
    orig = getattr(exc, "orig", None)
    if getattr(orig, "sqlstate", None) != _UNIQUE_VIOLATION:
        return False
    return _OPEN_REQUEST_INDEX in str(orig)


async def open_request(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    security_finding_id: uuid.UUID,
    team_id: uuid.UUID,
    target_status: str,
    justification: str,
    caller_subject: str,
) -> TransitionApproval:
    """Record a request on an identity row and leave the finding where it is.

    The finding does not move now. Moving it and recording the request would
    mean the risk was accepted the moment it was proposed, which is the thing
    the policy asked to prevent. ``caller_subject`` names the subject as the
    caller sent it, for the refusal of a second request (:func:`already_open`).
    """
    row = TransitionApproval(
        security_finding_id=security_finding_id,
        team_id=team_id,
        target_status=target_status,
        justification=justification,
        requested_by_user_id=actor.id,
        state="pending",
    )
    # The audit row is built at flush time from the context; record it under
    # the finding's group rather than none.
    bind_audit_team(team_id)
    session.add(row)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        if not _is_open_request_conflict(exc):
            # A different constraint failed (a vanished team). Reporting it
            # as "a request is already waiting" would send the caller to look
            # for a queue entry that does not exist.
            raise
        # The partial unique index caught a second open request. Two people
        # queueing different outcomes would leave the approver deciding a
        # question they cannot see the whole of.
        raise already_open(caller_subject) from exc
    await session.commit()
    await session.refresh(row)
    log.info(
        "transition_approval_requested",
        security_finding_id=str(security_finding_id),
        target_status=target_status,
    )
    return row


#: Asking for a change needs what making it directly needs (developer), held
#: in the subject's group. The route's ``require_role`` only sets a floor on
#: the highest role a person holds anywhere.
REQUEST_MIN_ROLE = "developer"

#: The fixed answers of a refusal for the lock (no internal state in them).
_BUSY = "an upload or a scan of this finding is being judged; try again shortly"
_ARCHIVED = "the project is archived; its findings and holds do not change"


async def assert_may_request(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> str:
    """403 unless the caller is at least a developer in ``group_id``; returns
    the role (cascade-aware) the caller holds there.

    Called after the existence check, so a caller outside the group has
    already heard 404.
    """
    role = await effective_project_role(session, actor, group_id)
    if role is None or not _has_at_least(role, REQUEST_MIN_ROLE):
        log.warning(
            "transition_approval.request.role_insufficient",
            actor_id=str(actor.id),
            group_id=str(group_id),
        )
        raise ApprovalForbidden(
            f"asking for a change requires role >= {REQUEST_MIN_ROLE} in the subject's group"
        )
    return role


async def assert_may_decide(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> str:
    """403 unless the caller administers ``group_id`` (its role there,
    cascade-aware, not the principal's role map); returns that role.

    Called after the existence check. ``_has_team_admin`` gets the role read
    here, never None: without it the principal's own map would answer.
    """
    role = await effective_project_role(session, actor, group_id)
    if role is None or not _has_team_admin(actor, group_id, role=role):
        log.warning(
            "transition_approval.decide.role_insufficient",
            actor_id=str(actor.id),
            group_id=str(group_id),
        )
        raise ApprovalForbidden(
            "deciding a transition request requires role >= team_admin in the project's team"
        )
    return role


@dataclass(frozen=True)
class _SnapshotScope:
    """A scan finding row's project and gate, read without a lock: what a
    request answers before it waits for the pair's judgment lock."""

    finding_id: uuid.UUID
    project: Project
    check_type: str | None


async def _load_finding_scope(
    session: AsyncSession, finding_id: uuid.UUID
) -> _SnapshotScope | None:
    """The project that decides who may see the finding, and its gate."""
    row = (
        await session.execute(
            select(VulnerabilityFinding.id, Project, Scan.kind)
            .join(Scan, Scan.id == VulnerabilityFinding.scan_id)
            .join(Project, Project.id == Scan.project_id)
            .where(VulnerabilityFinding.id == finding_id)
        )
    ).first()
    if row is None:
        return None
    _id, project, kind = row
    return _SnapshotScope(finding_id, project, CHECK_TYPE_BY_SCAN_KIND.get(str(kind)))


def _archived() -> Exception:
    from services.finding_approval_service import ApprovalSubjectState

    return ApprovalSubjectState(_ARCHIVED)


async def _reauthorise(
    session: AsyncSession,
    actor: CurrentUser,
    pair: LockedPair,
    project: Project,
    role: str,
    *,
    deny: Callable[[], Exception],
    resource_id: uuid.UUID,
    deciding: bool,
) -> str:
    """The project's group as it is under the lock: a project moved to
    another group while the call waited is authorized again there (404, then
    the role, 403). Returns the role the call goes on with."""
    if pair.group_id == project.team_id:
        return role
    await assert_team_access(
        session,
        actor,
        pair.group_id,
        log=log,
        resource="transition_approval",
        resource_id=str(resource_id),
        deny=deny,
    )
    if deciding:
        return await assert_may_decide(session, actor, pair.group_id)
    return await assert_may_request(session, actor, pair.group_id)


async def request_transition(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    finding_id: uuid.UUID,
    target_status: str,
    justification: str,
) -> TransitionApproval:
    """Ask for a change the policy says one person may not make, naming the
    scan finding row (the API's ``finding_id``). The request is stored on the
    identity row the row links to.

    Requesting is held to the same bar as making the change directly: the same
    transition matrix, the same grade. Answer order: 404 for a finding the
    caller cannot see, 403 for a role below developer or a grade the target
    needs, 409 for an archived project; under the lock the same again for a
    project that moved, then the request's own checks.
    """

    def hidden() -> Exception:
        return ApprovalNotFound(f"vulnerability finding {finding_id} not found")

    scope = await _load_finding_scope(session, finding_id)
    if scope is None or scope.check_type is None:
        raise hidden()
    project = scope.project

    # Existence-hide, matching the transition endpoint: a caller outside the
    # team learns nothing about whether the finding exists.
    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="transition_approval",
        resource_id=str(finding_id),
        deny=hidden,
    )
    role = await assert_may_request(session, actor, project.team_id)
    _assert_grade(actor, project.team_id, target_status, role=role)
    if project.archived_at is not None:
        raise _archived()

    try:
        async with _verdict_write(
            session, project_id=project.id, check_type=scope.check_type
        ) as pair:
            role = await _reauthorise(
                session,
                actor,
                pair,
                project,
                role,
                deny=hidden,
                resource_id=finding_id,
                deciding=False,
            )
            # Again: the project may have moved or been archived meanwhile.
            _assert_grade(actor, pair.group_id, target_status, role=role)
            if pair.archived_at is not None:
                raise _archived()
            subject = (await pair.load([finding_id])).get(finding_id)
            if subject is None:
                raise hidden()  # gone while the request waited

            if target_status not in await statuses_requiring_approval(session, project.id):
                # Nothing to review. Writing a request here would leave a row
                # nobody is obliged to answer, and the caller can make this
                # change themselves.
                raise ApprovalNotRequired(
                    f"status {target_status!r} does not need a second person for this project"
                )
            # The decision is applied by the finding layer, whose rules ban
            # some targets on a gate (``suppressed``: an exception is the way).
            # Refused here, so no request is opened that no decision can
            # apply; until 0.31.0 a pair not cut over took these.
            banned = GATE_FORBIDDEN_TARGETS.get(scope.check_type, frozenset())
            if target_status in banned:
                raise TransitionInvalid(
                    f"a {scope.check_type} finding cannot be moved to {target_status!r} "
                    "through a request; ask for an exception instead"
                )
            # The person's verdict, read under the lock (D2b-23).
            _assert_can_transition(
                actor,
                current_status=subject.current,
                target_status=target_status,
                team_id=pair.group_id,
                role=role,
            )
            _assert_justification_sufficient(target_status, justification)

            return await open_request(
                session,
                actor,
                security_finding_id=subject.row_id,
                team_id=pair.group_id,
                target_status=target_status,
                justification=justification,
                caller_subject=f"finding {finding_id}",
            )
    except VulnerabilityBusy as exc:
        raise ApprovalSubjectBusy(_BUSY) from exc
    except VulnerabilityNotFound as exc:
        # The project went while the call waited.
        await session.rollback()
        raise hidden() from exc
    except BaseException:
        # Release the pair's lock now rather than when the session closes.
        await session.rollback()
        raise


__all__ = [
    "ApprovalAlreadyDecided",
    "ApprovalAlreadyOpen",
    "ApprovalForbidden",
    "ApprovalNotFound",
    "ApprovalNotRequired",
    "ApprovalSelfDecision",
    "ApprovalSubjectBusy",
    "TransitionApprovalError",
    "already_open",
    "assert_may_decide",
    "assert_may_request",
    "open_request",
    "request_transition",
]
