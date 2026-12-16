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

Stage 2b (unit 2b-08c): a request and a decision on an SCA finding take the
judgment lock of the finding's pair ``(project, gate)`` and read the pair's
cutover state under it (:func:`services.sca_verdict.locked_pair`), so they
never interleave with the cutover. On a pair not cut over everything is as
before: the request names the scan row (``finding_id``) and is checked from
its status. On a cut-over pair the verdict lives on the identity row: the
request names it (the ``security_finding`` kind, decided through
:mod:`services.finding_approval_service`) and is checked from the person's
verdict, ``coalesce(verdict_status, 'new')``. The cutover moves every request
of the old kind still waiting to the identity row (unit 2b-10b); a decision
that waited for the lock while it did answers 404. One of the old kind found
open on a cut-over pair otherwise is decided here, checked from the same
verdict and applied through the accessor to the identity row.

The role is the caller's role on the finding's own group, cascade-aware
(:func:`services.security_check_access.effective_project_role`), not the
principal's role map. A lock wait that runs out, or a deadlock, answers
:class:`ApprovalSubjectBusy` (503 with ``Retry-After``).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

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
    SecurityCheckJudgmentState,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from services.gate_policy_service import statuses_requiring_approval
from services.sca_verdict import LockedPair, scan_gate
from services.security_check_access import effective_project_role
from services.vulnerability_service import (
    VulnerabilityBusy,
    VulnerabilityNotFound,
    _assert_can_transition,
    _assert_grade,
    _assert_justification_sufficient,
    _has_team_admin,
    _verdict_write,
    update_vulnerability_status,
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
    finding_id: uuid.UUID | None = None,
    security_finding_id: uuid.UUID | None = None,
    team_id: uuid.UUID,
    target_status: str,
    justification: str,
    caller_subject: str | None = None,
) -> TransitionApproval:
    """Record a request and leave the finding where it is.

    The finding does not move now. Moving it and recording the request would
    mean the risk was accepted the moment it was proposed, which is the thing
    the policy asked to prevent.

    The subject is the scan row (``finding_id``) or, on a cut-over pair, the
    identity row (``security_finding_id``); exactly one. ``caller_subject``
    names the subject as the caller sent it, for the refusal of a second
    request (:func:`already_open`); by default the stored one.
    """
    if (finding_id is None) == (security_finding_id is None):
        raise ValueError("name exactly one of finding_id and security_finding_id")
    subject_id = finding_id if finding_id is not None else security_finding_id
    row = TransitionApproval(
        finding_id=finding_id,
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
            # A different constraint failed: a finding deleted by a rescan's
            # wipe-and-replace, a vanished team. Reporting those as "a request
            # is already waiting" would send the caller to look for a queue
            # entry that does not exist, so they surface as the errors they are.
            raise
        # The partial unique index caught a second open request. Two people
        # queueing different outcomes would leave the approver deciding a
        # question they cannot see the whole of.
        raise already_open(caller_subject or f"finding {subject_id}") from exc
    await session.commit()
    await session.refresh(row)
    log.info(
        "transition_approval_requested",
        finding_id=str(subject_id),
        target_status=target_status,
    )
    return row


async def decide(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    approval_id: uuid.UUID,
    approve: bool,
    note: str | None,
) -> TransitionApproval:
    """Approve or reject, by someone who did not ask.

    Writes the decision and leaves the transaction open. Applying the change is
    the caller's job: this module owns the decision and the vulnerability
    service owns what a status change means, and folding the two together here
    would put the transition rules in two places. Committing here instead would
    split them across two transactions, which is worse than either.

    The row is locked for the read. Without it, two decisions on the same
    request both see ``pending``, both pass, and the later commit overwrites
    the earlier one's state, deciding user and note. One approver sending
    approve and reject together could then leave the finding suppressed and the
    record reading "rejected", which inverts the only thing this row is for.
    """
    row = (
        await session.execute(
            select(TransitionApproval)
            .where(TransitionApproval.id == approval_id)
            .with_for_update()
            # The caller usually loaded this row unlocked a moment ago; without
            # this the locked read hands back that copy, still ``pending``,
            # and two concurrent decisions both pass the state check.
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if row is None or row.finding_id is None:
        raise ApprovalNotFound(f"approval {approval_id} not found")

    # Who is asking comes before what state the row is in (hardening rule 1):
    # the requester is the wrong person whatever the row says, and stays so.
    if row.requested_by_user_id is not None and row.requested_by_user_id == actor.id:
        raise ApprovalSelfDecision(
            "the person who asked for this change cannot be the one who approves it"
        )

    if row.state != "pending":
        raise ApprovalAlreadyDecided(f"approval {approval_id} was already {row.state}")

    if row.requested_by_user_id is None:
        # The requester's account is gone, so the row can no longer show that
        # two different people were involved. Deciding it would record an
        # agreement whose other half cannot be named, which is the opposite of
        # what the record exists for. A fresh request names somebody again.
        raise ApprovalForbidden("this request no longer names who asked for it; open a new one")

    row.state = "approved" if approve else "rejected"
    row.decided_by_user_id = actor.id
    row.decision_note = note
    row.decided_at = datetime.now(tz=UTC)
    await session.flush()
    log.info(
        "transition_approval_decided",
        approval_id=str(approval_id),
        state=row.state,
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
    """An SCA finding's project, gate and whether its pair is cut over, read
    without a lock: what a request or a decision answers before it waits for
    the pair's judgment lock. The lock reads the pair state again."""

    finding_id: uuid.UUID
    project: Project
    check_type: str | None
    cut_over: bool


async def _load_finding_scope(
    session: AsyncSession, finding_id: uuid.UUID
) -> _SnapshotScope | None:
    """The project that decides who may see the finding, and its pair."""
    J = SecurityCheckJudgmentState
    row = (
        await session.execute(
            select(VulnerabilityFinding.id, Project, Scan.kind, J.sca_verdict_cutover_at)
            .join(Scan, Scan.id == VulnerabilityFinding.scan_id)
            .join(Project, Project.id == Scan.project_id)
            .outerjoin(J, (J.project_id == Project.id) & (J.check_type == scan_gate(Scan.kind)))
            .where(VulnerabilityFinding.id == finding_id)
        )
    ).first()
    if row is None:
        return None
    _id, project, kind, cutover_at = row
    return _SnapshotScope(
        finding_id, project, CHECK_TYPE_BY_SCAN_KIND.get(str(kind)), cutover_at is not None
    )


async def has_open_snapshot_request(session: AsyncSession, security_finding_id: uuid.UUID) -> bool:
    """Whether a request of the old kind (on a scan row) is still waiting on a
    scan row linked to this identity row. Read under the pair's lock.

    One open request per finding: on a cut-over pair the identity row is the
    finding, so a request opened on one of its scan rows before the cutover
    still counts. The cutover moves those to the identity row (unit 2b-10b),
    so after it this finds none; it stays as a guard, since a pair whose
    cutover time were set without the move would otherwise take a second
    request.
    """
    found = (
        await session.execute(
            select(TransitionApproval.id)
            .join(VulnerabilityFinding, VulnerabilityFinding.id == TransitionApproval.finding_id)
            .where(
                VulnerabilityFinding.security_finding_id == security_finding_id,
                TransitionApproval.state == "pending",
            )
            .limit(1)
        )
    ).first()
    return found is not None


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
    """Ask for a change the policy says one person may not make.

    Requesting is held to the same bar as making the change directly: the same
    transition matrix, the same grade. Letting a lower grade request would be a
    kinder workflow and may well be the right one later, but it widens who can
    start a risk acceptance, and widening later is easy where narrowing later
    breaks whatever people have built on it.

    On a cut-over pair the request names the identity row and is checked from
    the person's verdict; the grade (403) and an archived project (409) are
    answered first, as the stage 2a request does.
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
    if scope.cut_over:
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
            if pair.cut_over:
                # Again: the pair may have been cut over while this waited.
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
            if pair.cut_over and await has_open_snapshot_request(session, subject.row_id):
                raise already_open(f"finding {finding_id}")
            # The value read under the lock: the scan row's status, or the
            # person's verdict on a cut-over pair (D2b-23).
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
                finding_id=None if pair.cut_over else finding_id,
                security_finding_id=subject.row_id if pair.cut_over else None,
                team_id=pair.group_id,
                target_status=target_status,
                justification=justification,
                # On a cut-over pair the request is stored on the identity
                # row; the caller sent the scan row's id.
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


async def decide_and_apply(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    approval_id: uuid.UUID,
    approve: bool,
    note: str | None,
) -> TransitionApproval:
    """Record the decision and, when it is yes, make the change.

    The transition runs through the ordinary status-update path rather than a
    shortcut, so an approved change is audited, mirrored into the VEX analysis
    state, and validated against the matrix exactly like a direct one. A
    shortcut here would be a second place where a status change means something
    slightly different. That path writes through the verdict accessor: the
    scan row on a pair not cut over, the identity row on a cut-over one.

    The pair's judgment lock is taken before the decision and held until the
    commit, so the finding's verdict is read once, under it, for the check
    and for the write.
    """
    row = (
        await session.execute(
            select(TransitionApproval).where(TransitionApproval.id == approval_id)
        )
    ).scalar_one_or_none()
    if row is None or row.finding_id is None:
        # A row without an SCA finding names a security finding, a hold or an
        # exception. Those have their own decision path and authorization; this
        # one must not reject them on a team check alone, so it answers as if
        # the row did not exist.
        raise ApprovalNotFound(f"approval {approval_id} not found")
    sca_finding_id = row.finding_id
    target_status = row.target_status
    requester = row.requested_by_user_id

    def hidden() -> Exception:
        return ApprovalNotFound(f"approval {approval_id} not found")

    # The group comes from the finding's project as it is now, not from the
    # row's ``team_id``, which was copied when the request was opened: a
    # project moved to another group since then is decided by that group's
    # administrators, and the old group learns nothing about it.
    scope = await _load_finding_scope(session, sca_finding_id)
    if scope is None or scope.check_type is None:
        raise hidden()
    project = scope.project

    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="transition_approval",
        resource_id=str(approval_id),
        deny=hidden,
    )
    role = await assert_may_decide(session, actor, project.team_id)
    # Also checked inside ``decide``; here so the requester hears that they
    # are the wrong person before anything about the finding's state.
    if requester is not None and requester == actor.id:
        raise ApprovalSelfDecision(
            "the person who asked for this change cannot be the one who approves it"
        )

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
                resource_id=approval_id,
                deciding=True,
            )
            # The cutover moves a waiting request to the identity row under
            # this lock (unit 2b-10b). A decision that waited for it while it
            # ran finds the request gone from this path: 404 before anything
            # about the finding's state (hardening rule 1), and nothing
            # written. Asked again, the request is decided as the identity
            # row's (the security finding path).
            still_names = (
                await session.execute(
                    select(TransitionApproval.finding_id).where(
                        TransitionApproval.id == approval_id
                    )
                )
            ).scalar_one_or_none()
            if still_names != sca_finding_id:
                raise hidden()
            subject = (await pair.load([sca_finding_id])).get(sca_finding_id)
            if subject is None:
                raise hidden()
            if approve:
                # A request opened before the pair was cut over: the stage 2a
                # rule holds on the cut-over pair. Rejecting stays possible.
                if pair.cut_over and pair.archived_at is not None:
                    raise _archived()
                if subject.current != target_status:
                    # Check the transition before recording the agreement:
                    # a finding that moved while the request waited would
                    # otherwise be found out only once the decision was
                    # written. Read under the lock (the person's verdict on a
                    # cut-over pair), so it holds for the write below.
                    _assert_can_transition(
                        actor,
                        current_status=subject.current,
                        target_status=target_status,
                        team_id=pair.group_id,
                        role=role,
                    )

            bind_audit_team(pair.group_id)
            decided = await decide(
                session, actor, approval_id=approval_id, approve=approve, note=note
            )
            if decided.state == "approved":
                # The justification travels with the request: the reason the
                # approver agreed to is the reason recorded on the finding,
                # not a new one typed at apply time.
                #
                # One transaction covers the decision and the change. Two
                # would leave a window where the row says approved and the
                # finding never moved, and the request could not be decided
                # again to fix it.
                await update_vulnerability_status(
                    session,
                    finding_id=sca_finding_id,
                    actor=actor,
                    target_status=decided.target_status,
                    justification=decided.justification,
                    approved_request_id=decided.id,
                    commit=False,
                )
                # Stamped after, not before: the check inside reads this
                # column to see whether the agreement has already been used,
                # so setting it first would make every approval look spent and
                # refuse its own transition.
                decided.applied_at = datetime.now(tz=UTC)
            await session.commit()
    except VulnerabilityBusy as exc:
        raise ApprovalSubjectBusy(_BUSY) from exc
    except VulnerabilityNotFound as exc:
        # The project went while the call waited.
        await session.rollback()
        raise hidden() from exc
    except BaseException:
        await session.rollback()
        raise
    await session.refresh(decided)
    return decided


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
    "decide",
    "decide_and_apply",
    "has_open_snapshot_request",
    "open_request",
    "request_transition",
]
