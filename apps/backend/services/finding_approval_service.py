# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Two-person approvals for every subject a request can name.

Since migration 0105 a request names an SCA finding, a security finding, a hold
(a batch of resolutions held for a person) or a finding exception. This module
is the one entry point for all four: request, decide, list what is pending.
The SCA kind keeps its own service (:mod:`services.transition_approval_service`)
and is delegated to unchanged; the other three share one flow here and differ
only in the per-kind rules of a :class:`_Subject`.

The rules every kind keeps:

* The group is derived from the subject as it is now: the finding's or the
  hold's project, the exception's project or group. Never from the client and
  never from the row's ``team_id``, which is a copy taken when the request was
  opened and goes stale when a project moves.
* Permission is answered before state (hardening rule 1): a caller outside the
  group gets 404, a caller without the grade or the wrong person gets 403, and
  only then does a request that is decided, or a subject that moved, get 409.
* The requester never decides. For a hold, neither does the person who
  designated the baseline key of the run that made the hold, nor the person
  who made that key (upload contract 4.5): one person must not be able to make
  a key, upload results with findings removed and release the resulting hold.
* A change on the findings layer takes the ``(project_id, check_type)``
  judgment lock before reading its rows ``FOR UPDATE`` (plan revision 1, R5),
  in the order the ingest takes them. A request takes it too: a hold release
  skips findings with an open request (R7), and a request inserted while the
  release runs would otherwise land on a finding the release just resolved.
* Each change writes one audit row through the ORM listener: the approval row
  on request and on decision, and the exception row when a decision changes
  it. ``transition_approvals`` and ``finding_exceptions`` are audited tables,
  and the listener redacts the diff (``core.audit.mask_sensitive_columns``).
  The group recorded on the audit row is the derived one.

Overlap between subjects (plan section 6). One open request per subject is
enforced by a partial unique index per column. Requests on different subjects
that cover the same finding are allowed together: an exception request is
independent of a status request on the same finding, and a hold request may
be open while some of the hold's findings have a status request of their own.
The hold release (unit 2a-10) leaves such findings in the hold rather than
resolving them under a request that asked for something else;
:func:`security_findings_with_open_approval` is what it reads.

What an approval changes, per kind:

* SCA finding: the status transition, in the same transaction (unchanged).
* Exception: the exception row becomes ``approved`` (approver and time) or
  ``rejected`` (reason required). An approval also records the exception on
  every finding it covers (``active_exception_id``, unit 2a-11) under the
  judgment lock of each pair it reaches
  (:func:`services.finding_exception_service.apply_approval`); an exception
  of an archived project is not approved (409), and one whose expiry date no
  longer fits ``SECURITY_FINDING_EXCEPTION_MAX_DAYS``, counted from the day it
  was asked for, is refused (409).
* Security finding: the transition, in the same transaction and under the
  same rules as a direct one (:mod:`services.security_finding_transition`:
  the SCA matrix, the gate's ban list, a secret's revocation), written by
  :func:`services.security_finding_write_service.write_transitions` with its
  explicit audit row (unit 2a-09). The request's justification is the
  recorded reason, and for a secret also the revocation note, confirmed by
  the person who asked when they asked.
* Hold: the release, in the same transaction
  (:func:`services.security_finding_holds.release_hold`, unit 2a-10): the
  held resolutions are recorded at the hold run's ``received_at``, findings
  with an open request of their own stay in the hold (R7), and approving a
  release that would leave everything there is refused (409). Who may not
  decide: see :func:`services.security_finding_holds.release_refusal`. A hold
  that closes by any other path closes its waiting request with it.

None of the three new kinds is reachable while
``SECURITY_FINDING_STATES_ENABLED`` is off (R8): requests naming them answer
404 and the queue lists SCA requests only. The exception is a package finding
of a pair cut over to the findings layer (stage 2b): its verdict is the SCA
finding's, which the SCA API keeps writing with the flag off, so its request
stays reachable and listed.

Package findings of a cut-over pair (unit 2b-08c, D2b-23). A request on an SCA
finding of such a pair is opened on its identity row, as this module's
``security_finding`` kind (:func:`services.transition_approval_service.
request_transition`). Its request and decision checks read the person's
verdict, ``coalesce(verdict_status, 'new')``, under the judgment lock (a
pull-request-only or automatically resolved finding takes a request), and
the approval writes through the verdict accessor
(:func:`services.security_finding_write_service.write_transitions`), which
keeps an automatic resolution. Such a row is a finding of this module even
when an upload judges the pair's lifecycle: the verdict is shared (D2b-10).
Only an upload's row of a pair the portal judges is the secondary source's
(the row level rule, :func:`services.security_check_baseline_source.
row_secondary_condition`). Requests on a pair not cut over are as before.

Roles are read on the subject's group, cascade-aware
(:func:`services.security_check_access.effective_project_role`), never from
the principal's role map.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast

import structlog
from sqlalchemy import Text, and_, func, or_, select
from sqlalchemy import cast as sql_cast
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from core.audit import bind_audit_team
from core.authz import assert_team_access, is_super_admin, super_admin_group_filter
from core.config import (
    security_finding_api_lock_timeout_seconds,
    security_finding_states_enabled,
)
from core.security import CurrentUser
from models import (
    ComponentVersion,
    FindingException,
    Project,
    Scan,
    SecurityFinding,
    SecurityFindingHold,
    TransitionApproval,
    Vulnerability,
    VulnerabilityFinding,
)
from models.security_finding_vocab import (
    EXCEPTION_ACTIVE_STATUS,
    PACKAGE_CHECK_TYPES,
    RESOLVED_STATUS,
)
from models.transition_approval import (
    TRANSITION_APPROVAL_SUBJECT_COLUMNS,
    ApprovalSubjectKind,
)
from services import transition_approval_service as sca
from services.gate_policy_service import statuses_requiring_approval
from services.group_service import group_scoped_subquery_predicate
from services.sca_verdict import scan_gate
from services.security_check_baseline_source import (
    cut_over_condition,
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_check_ingest_service import acquire_judgment_lock_async
from services.security_finding_transition import assert_reason, assert_transition, is_secret
from services.transition_approval_service import (
    ApprovalAlreadyDecided,
    ApprovalForbidden,
    ApprovalNotFound,
    ApprovalNotRequired,
    ApprovalSelfDecision,
    ApprovalSubjectBusy,
    TransitionApprovalError,
    _is_open_request_conflict,
    already_open,
    assert_may_request,
    has_open_snapshot_request,
)
from services.vulnerability_service import (
    STATUS_REQUIRES_TEAM_ADMIN,
    VulnerabilityForbidden,
    _has_team_admin,
)

log = structlog.get_logger("services.finding_approval")

#: Postgres SQLSTATE for ``lock_timeout`` expiring.
_LOCK_NOT_AVAILABLE = "55P03"
#: ``lock_not_available`` and ``deadlock_detected``.
_BUSY_SQLSTATES = frozenset({_LOCK_NOT_AVAILABLE, "40P01"})

#: ``finding_exceptions.reject_reason`` is ``varchar(2000)``. The whole note
#: stays on the approval row's ``decision_note``.
_REJECT_REASON_MAX = 2000


class ApprovalSubjectState(TransitionApprovalError):
    """The subject is not in a state this request can be opened or approved in.

    A hold that is no longer open, an exception that is no longer requested or
    whose expiry date has passed, a security finding outside the workflow.
    """


class ApprovalSecondarySource(ApprovalSubjectState):
    """The subject's gate takes its baseline from the portal's own scan: its
    uploaded findings are the secondary source and their state is not managed
    here (unit 2a-10). Answered with the ``subject_state`` token and a problem
    type of its own."""


async def _refuse_secondary(session: AsyncSession, scope: SubjectScope) -> None:
    from services.security_finding_write_service import secondary_gates

    assert scope.project_id is not None and scope.check_type is not None
    if await secondary_gates(session, scope.project_id, [scope.check_type]):
        raise ApprovalSecondarySource(
            "this check takes its baseline from the portal's own scan; its uploaded "
            "findings and their holds are not changed here"
        )


async def _refuse_secondary_hold(
    session: AsyncSession, scope: SubjectScope, hold: SecurityFindingHold
) -> None:
    """409 for a hold of the secondary source, by the hold's unit (unit
    2b-11): an upload's hold on a gate whose uploads are secondary, or a
    portal unit's hold on a pair the portal no longer judges. A portal unit's
    hold on a pair the portal judges is released like any other."""
    from services.security_check_baseline_source import is_hold_secondary

    assert scope.project_id is not None and scope.check_type is not None
    project_id, check_type, unit_id = scope.project_id, scope.check_type, hold.unit_id
    if await session.run_sync(
        lambda sync: is_hold_secondary(sync, project_id, check_type, unit_id)
    ):
        raise ApprovalSecondarySource(
            "this hold belongs to the secondary source of its check; its findings "
            "and their holds are not changed here"
        )


class ApprovalKeyHolder(ApprovalForbidden):
    """The caller designated or made the baseline key behind this hold (contract 4.5)."""


class ApprovalTargetRetirer(ApprovalForbidden):
    """The caller retired the scan target whose hold this is (unit 2a-10).

    Answered with the ``self_decision`` token (deciding on one's own act) and
    a problem type of its own, so the client vocabulary stays as it is.
    """


class ApprovalApplyUnavailable(TransitionApprovalError):
    """Approving this kind needs the unit that applies it, which is not in yet.

    No kind raises it since unit 2a-10; the class and its ``apply_unavailable``
    token stay because the token is part of the client contract
    (``tests/contracts/approval-failure-reasons.json``).
    """


class ApprovalExceptionSecondarySource(ApprovalSecondarySource):
    """An exception of one finding whose gate's uploads are the secondary
    source (R14, 2a-13): that finding has no state to accept. Its own problem
    type, ``finding-exception-secondary-source``."""


class ApprovalNoteRequired(TransitionApprovalError):
    """Rejecting an exception needs a reason (plan UI 9)."""


@dataclass(frozen=True)
class SubjectScope:
    """What a request is about, and the group that decides who may touch it."""

    kind: ApprovalSubjectKind
    subject_id: uuid.UUID
    group_id: uuid.UUID
    project_id: uuid.UUID | None
    check_type: str | None


@dataclass(frozen=True)
class ApprovalSubjectDetails:
    """What the queue shows of a request's subject (unit 2b-15).

    Read for the queue only. After the SCA verdict cutover a request on a
    package finding names the identity row (``security_finding``) where it
    named the scan row (``sca_finding``) before; the screen lists both as one
    kind and needs the same facts from either.
    """

    #: The check the subject belongs to (``sca``, ``container``, ``sast``,
    #: ...). For a scan row, the gate of its scan's kind. Null for an
    #: exception whose scope names no check.
    check_type: str | None
    #: The scan row the project's Vulnerabilities tab opens: the request's own
    #: scan row, or for an identity row the row linked to it on the latest
    #: scan that saw it. Null when no scan row stands behind the subject.
    vulnerability_finding_id: uuid.UUID | None
    #: The advisory id of a package finding, the rule id of any other.
    subject_ref: str | None
    #: The package of a package finding.
    subject_package_purl: str | None
    #: Where a code or configuration finding is.
    subject_location: str | None
    severity: str | None


@dataclass(frozen=True)
class ApprovalView:
    """A request with the scope derived from its subject, for the response."""

    row: TransitionApproval
    kind: ApprovalSubjectKind
    group_id: uuid.UUID
    project_id: uuid.UUID | None
    details: ApprovalSubjectDetails | None = None


def subject_kind_of(row: TransitionApproval) -> ApprovalSubjectKind:
    """The kind of the one subject column that is set."""
    for kind, column in TRANSITION_APPROVAL_SUBJECT_COLUMNS.items():
        if getattr(row, column) is not None:
            return cast(ApprovalSubjectKind, kind)
    # ck_transition_approvals_one_subject makes this unreachable.
    raise ValueError(f"approval {row.id} names no subject")


def _subject_id(row: TransitionApproval, kind: ApprovalSubjectKind) -> uuid.UUID:
    value = getattr(row, TRANSITION_APPROVAL_SUBJECT_COLUMNS[kind])
    assert isinstance(value, uuid.UUID)
    return value


# ---------------------------------------------------------------------------
# Per-kind rules
# ---------------------------------------------------------------------------


class _Subject:
    """The rules one kind of subject adds to the shared flow.

    Methods are called in this order, each only after the one before passed:
    ``scope`` (no lock), ``check_request_grade`` or ``check_decider`` (403),
    then under the lock with the subject row locked, ``check_request`` or
    ``check_approvable`` (409, 422), and on a decision ``apply``. ``role`` is
    the caller's role on the subject's group (cascade-aware).
    """

    kind: ApprovalSubjectKind
    model: type[Any]
    #: An archived project's findings and holds do not change, so a request
    #: on them is neither opened nor approved (409). Exceptions are 2a-11's.
    refuses_archived: bool = False

    async def scope(self, session: AsyncSession, subject_id: uuid.UUID) -> SubjectScope | None:
        raise NotImplementedError

    async def reachable_while_off(self, session: AsyncSession, scope: SubjectScope) -> bool:
        """Whether the subject answers while ``SECURITY_FINDING_STATES_ENABLED``
        is off. None of the stage 2a subjects does."""
        return False

    def check_request_grade(
        self, actor: CurrentUser, scope: SubjectScope, target_status: str, role: str
    ) -> None:
        """403 when the caller may not ask for this. Membership is already checked."""

    async def check_request(
        self,
        session: AsyncSession,
        scope: SubjectScope,
        subject: Any,
        actor: CurrentUser,
        target_status: str,
        justification: str,
        *,
        role: str,
        revocation_confirmed: bool = False,
    ) -> None:
        raise NotImplementedError

    async def check_decider(
        self, session: AsyncSession, actor: CurrentUser, scope: SubjectScope
    ) -> None:
        """403 for people this kind excludes beyond the requester."""

    async def check_approvable(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        role: str,
    ) -> None:
        raise NotImplementedError

    def check_rejectable(self, subject: Any) -> None:
        """409 when a rejection would change a subject that has moved on.

        Rejecting a finding or hold request changes only the request, so it is
        always allowed. Rejecting an exception closes the exception too.
        """

    async def apply(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        approve: bool,
        note: str | None,
        now: datetime,
    ) -> None:
        raise NotImplementedError


async def _package_cut_over(session: AsyncSession, finding: SecurityFinding) -> bool:
    """The finding is a package finding of a pair cut over to the findings
    layer: its verdict is ``verdict_status`` (D2b-23). Read under the
    judgment lock in the checks and the write; the cutover takes it too."""
    if finding.check_type not in PACKAGE_CHECK_TYPES:
        return False
    from services.security_finding_write_service import cut_over_gates

    return bool(await cut_over_gates(session, finding.project_id, [finding.check_type]))


def _verdict_of(finding: SecurityFinding, cut_over: bool) -> str | None:
    """The status a person's request is checked from: the person's verdict,
    ``coalesce(verdict_status, 'new')``, on a cut-over package finding; the
    status otherwise (NULL outside the workflow)."""
    from services.sca_verdict import current_verdict

    return current_verdict(finding.verdict_status) if cut_over else finding.status


async def _refuse_secondary_finding(
    session: AsyncSession, scope: SubjectScope, finding: SecurityFinding, cut_over: bool
) -> None:
    """409 for a finding of the secondary source. On a cut-over package pair
    by the row: only an upload's row the portal has not seen, in a pair the
    portal judges (the portal's own rows are the ones it judges)."""
    if not cut_over:
        await _refuse_secondary(session, scope)
        return
    assert scope.project_id is not None and scope.check_type is not None
    secondary = (
        await session.execute(
            select(row_secondary_condition(scope.project_id, scope.check_type)).where(
                SecurityFinding.id == finding.id
            )
        )
    ).scalar_one()
    if secondary:
        raise ApprovalSecondarySource(
            "this finding comes from uploads the portal's own scan supersedes; its "
            "state is not changed here"
        )


class _SecurityFindingSubject(_Subject):
    kind: ApprovalSubjectKind = "security_finding"
    model = SecurityFinding
    refuses_archived = True

    async def scope(self, session: AsyncSession, subject_id: uuid.UUID) -> SubjectScope | None:
        # A package finding of a cut-over pair is a finding here whichever
        # source judges its lifecycle: it carries the SCA finding's verdict,
        # which the SCA API writes, and its requests are opened from there.
        visible = or_(
            ~portal_observation_condition(),
            cut_over_condition(SecurityFinding.project_id, SecurityFinding.check_type),
        )
        found = (
            await session.execute(
                select(SecurityFinding.project_id, SecurityFinding.check_type, Project.group_id)
                .join(Project, Project.id == SecurityFinding.project_id)
                .where(SecurityFinding.id == subject_id, visible)
            )
        ).first()
        if found is None:
            return None
        return SubjectScope(self.kind, subject_id, found[2], found[0], found[1])

    async def reachable_while_off(self, session: AsyncSession, scope: SubjectScope) -> bool:
        if scope.check_type not in PACKAGE_CHECK_TYPES or scope.project_id is None:
            return False
        from services.security_finding_write_service import cut_over_gates

        return bool(await cut_over_gates(session, scope.project_id, [scope.check_type]))

    def check_request_grade(
        self, actor: CurrentUser, scope: SubjectScope, target_status: str, role: str
    ) -> None:
        # The same bar as making the change directly, as for SCA findings.
        if target_status in STATUS_REQUIRES_TEAM_ADMIN and not _has_team_admin(
            actor, scope.group_id, role=role
        ):
            raise VulnerabilityForbidden(
                f"transitioning a finding to {target_status!r} requires role >= team_admin"
            )

    async def check_request(
        self,
        session: AsyncSession,
        scope: SubjectScope,
        subject: Any,
        actor: CurrentUser,
        target_status: str,
        justification: str,
        *,
        role: str,
        revocation_confirmed: bool = False,
    ) -> None:
        assert scope.project_id is not None
        if target_status not in await statuses_requiring_approval(session, scope.project_id):
            raise ApprovalNotRequired(
                f"status {target_status!r} does not need a second person for this project"
            )
        finding = cast(SecurityFinding, subject)
        cut_over = await _package_cut_over(session, finding)
        await _refuse_secondary_finding(session, scope, finding, cut_over)
        current = _verdict_of(finding, cut_over)
        if current is None:
            raise ApprovalSubjectState(
                "this finding has no status yet: no baseline run has seen it"
            )
        if cut_over and await has_open_snapshot_request(session, finding.id):
            # A request opened on one of its scan rows before the cutover.
            raise already_open(f"security finding {finding.id}")
        # The rules of a direct transition: the matrix, the gate's ban list,
        # the justification, and a secret's revocation confirmation.
        assert_transition(
            check_type=finding.check_type,
            current=current,
            target=target_status,
            is_group_admin=_has_team_admin(actor, scope.group_id, role=role),
        )
        assert_reason(
            target=target_status,
            justification=justification,
            secret=is_secret(finding.check_type, finding.secret_category),
            revocation_confirmed=revocation_confirmed,
        )

    async def check_approvable(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        role: str,
    ) -> None:
        finding = cast(SecurityFinding, subject)
        current = _verdict_of(finding, await _package_cut_over(session, finding))
        if current is None:
            raise ApprovalSubjectState("this finding no longer has a status")
        if current != row.target_status:
            # Moved while the request waited: the change must still be one a
            # person could make directly now. The revocation was confirmed
            # when the request was opened (``check_request``).
            assert_transition(
                check_type=finding.check_type,
                current=current,
                target=row.target_status,
                is_group_admin=_has_team_admin(actor, scope.group_id, role=role),
            )
            assert_reason(
                target=row.target_status,
                justification=row.justification,
                secret=is_secret(finding.check_type, finding.secret_category),
                revocation_confirmed=True,
            )

    async def apply(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        approve: bool,
        note: str | None,
        now: datetime,
    ) -> None:
        if not approve:
            return
        finding = cast(SecurityFinding, subject)
        cut_over = await _package_cut_over(session, finding)
        # Under the lock, before anything is written; rejecting stays possible.
        await _refuse_secondary_finding(session, scope, finding, cut_over)
        if _verdict_of(finding, cut_over) == row.target_status:
            # Already there: the agreement is spent on nothing, as for SCA.
            return
        from services.security_finding_write_service import (
            TransitionSpec,
            write_transitions,
        )

        # A package finding of a cut-over pair is written through the verdict
        # accessor there (the person's verdict, the lifecycle only on a
        # tracked row that is not automatically resolved).
        await write_transitions(
            session,
            project_id=finding.project_id,
            group_id=scope.group_id,
            rows=[finding],
            spec=TransitionSpec(
                target=row.target_status,
                justification=row.justification,
                # The approver records the change, as for SCA; the person who
                # asked confirmed the revocation, when they asked.
                analyst_id=actor.id,
                confirmed_by=row.requested_by_user_id,
                confirmed_at=row.created_at,
                approval_id=row.id,
            ),
            now=now,
            actor_id=actor.id,
        )


class _HoldSubject(_Subject):
    kind: ApprovalSubjectKind = "hold"
    model = SecurityFindingHold
    refuses_archived = True

    async def scope(self, session: AsyncSession, subject_id: uuid.UUID) -> SubjectScope | None:
        found = (
            await session.execute(
                select(
                    SecurityFindingHold.project_id,
                    SecurityFindingHold.check_type,
                    Project.group_id,
                )
                .join(Project, Project.id == SecurityFindingHold.project_id)
                .where(SecurityFindingHold.id == subject_id)
            )
        ).first()
        if found is None:
            return None
        return SubjectScope(self.kind, subject_id, found[2], found[0], found[1])

    def check_request_grade(
        self, actor: CurrentUser, scope: SubjectScope, target_status: str, role: str
    ) -> None:
        # Releasing a hold is a Team Admin's act (D2-11); asking for the
        # release to be agreed is held to the same bar.
        if not _has_team_admin(actor, scope.group_id, role=role):
            raise ApprovalForbidden("releasing a hold requires role >= team_admin")

    async def check_request(
        self,
        session: AsyncSession,
        scope: SubjectScope,
        subject: Any,
        actor: CurrentUser,
        target_status: str,
        justification: str,
        *,
        role: str,
        revocation_confirmed: bool = False,
    ) -> None:
        assert scope.project_id is not None
        # Contract 4.5: a hold release goes through two people when the policy
        # names ``fixed``, the status the release records.
        if RESOLVED_STATUS not in await statuses_requiring_approval(session, scope.project_id):
            raise ApprovalNotRequired(
                "releasing a hold does not need a second person for this project"
            )
        if cast(SecurityFindingHold, subject).status != "open":
            raise ApprovalSubjectState("this hold has already been released or dismissed")
        await _refuse_secondary_hold(session, scope, cast(SecurityFindingHold, subject))

    async def check_decider(
        self, session: AsyncSession, actor: CurrentUser, scope: SubjectScope
    ) -> None:
        from services.security_finding_holds import (
            REFUSAL_KEY_HOLDER,
            REFUSAL_TARGET_RETIRER,
            key_holders,
            release_refusal,
        )

        holders = (await session.run_sync(lambda sync: key_holders(sync, [scope.subject_id]))).get(
            scope.subject_id
        )
        # Only baseline runs make holds, and every upload's baseline run had a
        # designation. When the designator cannot be named (the designation
        # went with its key, or the account was deleted) nobody can be shown
        # not to be that person: only a super admin decides then (unit
        # 2a-10), and never the key's maker. A key whose maker is unknown
        # excludes the designator only, as contract 4.5 allows. A portal
        # run's designator is the person who asked for its scan, as pinned
        # on the run (unit 2b-11b); the same function as the direct release.
        refusal = (
            release_refusal(holders, actor.id, super_admin=is_super_admin(actor))
            if holders is not None
            else "designator_unknown"
        )
        if refusal == REFUSAL_TARGET_RETIRER:
            raise ApprovalTargetRetirer(
                "the person who retired the scan target behind this hold cannot agree "
                "to release it"
            )
        if refusal == REFUSAL_KEY_HOLDER:
            raise ApprovalKeyHolder(
                "the person who designated or made the baseline key behind this hold, "
                "or who asked for the portal scan behind it, cannot agree to release it"
            )
        if refusal is not None:
            raise ApprovalKeyHolder(
                "the baseline key designation behind this hold no longer names who "
                "designated it; only a super admin who did not make the key may decide"
            )

    async def check_approvable(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        role: str,
    ) -> None:
        if cast(SecurityFindingHold, subject).status != "open":
            raise ApprovalSubjectState("this hold has already been released or dismissed")

    async def apply(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        approve: bool,
        note: str | None,
        now: datetime,
    ) -> None:
        if not approve:
            return
        await _refuse_secondary_hold(session, scope, cast(SecurityFindingHold, subject))
        from services.security_finding_holds import release_hold
        from services.security_finding_ingest import AuditBatch

        audit = AuditBatch.for_request(scope.group_id, actor.id)
        # The request being approved is written as approved before the
        # release closes the hold, so closing it does not close the request too.
        await session.flush()

        def release(sync: Any) -> Any:
            # The judgment lock and the hold row are held (``_lock``). No
            # autoflush: the explicit flush above is what writes the decision
            # first, and nothing else may depend on it happening by chance.
            with sync.no_autoflush:
                outcome = release_hold(
                    sync,
                    cast(uuid.UUID, row.hold_id),
                    actor_id=actor.id,
                    justification=row.justification,
                    audit=audit,
                    approval_id=row.id,
                )
            audit.flush(sync)
            return outcome

        outcome = await session.run_sync(release)
        if outcome.released == 0 and outcome.skipped:
            # R7 left everything in the hold: approving would spend the
            # agreement on nothing. Decide the findings' own requests first.
            raise ApprovalSubjectState(
                "every finding in this hold has its own open request; decide those first"
            )


async def _refuse_secondary_exception(
    session: AsyncSession, exception: FindingException, scope: SubjectScope
) -> None:
    """An exception of one finding of a secondary-source gate is refused (409)."""
    if exception.scope_kind != "finding" or scope.project_id is None:
        return
    from services.finding_exception_service import secondary_finding

    if await secondary_finding(session, scope.project_id, exception.security_finding_id):
        raise ApprovalExceptionSecondarySource(
            "this finding comes from uploads the portal's own scan supersedes; "
            "it takes no exception while the gate's baseline is the portal's scan"
        )


class _ExceptionSubject(_Subject):
    kind: ApprovalSubjectKind = "exception"
    model = FindingException
    #: A group rule has no project, so it is never archived.
    refuses_archived = True

    async def scope(self, session: AsyncSession, subject_id: uuid.UUID) -> SubjectScope | None:
        found = (
            await session.execute(
                select(
                    FindingException.project_id,
                    FindingException.check_type,
                    func.coalesce(Project.group_id, FindingException.group_id),
                )
                .outerjoin(Project, Project.id == FindingException.project_id)
                .where(FindingException.id == subject_id)
            )
        ).first()
        if found is None or found[2] is None:
            return None
        return SubjectScope(self.kind, subject_id, found[2], found[0], found[1])

    @staticmethod
    def _assert_open(exception: FindingException) -> None:
        if exception.status != "requested":
            raise ApprovalSubjectState(f"this exception is already {exception.status}")
        if exception.expires_on < datetime.now(tz=UTC).date():
            raise ApprovalSubjectState("this exception's expiry date has passed")

    async def check_request(
        self,
        session: AsyncSession,
        scope: SubjectScope,
        subject: Any,
        actor: CurrentUser,
        target_status: str,
        justification: str,
        *,
        role: str,
        revocation_confirmed: bool = False,
    ) -> None:
        # Every exception needs a second person; there is no policy to ask.
        exception = cast(FindingException, subject)
        self._assert_open(exception)
        await _refuse_secondary_exception(session, exception, scope)

    async def check_decider(
        self, session: AsyncSession, actor: CurrentUser, scope: SubjectScope
    ) -> None:
        requester = (
            await session.execute(
                select(FindingException.requested_by_user_id).where(
                    FindingException.id == scope.subject_id
                )
            )
        ).scalar_one_or_none()
        if requester is not None and requester == actor.id:
            raise ApprovalSelfDecision(
                "the person who asked for this exception cannot be the one who approves it"
            )

    def check_rejectable(self, subject: Any) -> None:
        # Not the expiry date: refusing an exception that ran out while it
        # waited is still a correct answer to the request.
        exception = cast(FindingException, subject)
        if exception.status != "requested":
            raise ApprovalSubjectState(f"this exception is already {exception.status}")

    async def check_approvable(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        role: str,
    ) -> None:
        exception = cast(FindingException, subject)
        self._assert_open(exception)
        if exception.requested_by_user_id is None:
            # The trigger would refuse it too; this says why.
            raise ApprovalForbidden(
                "this exception no longer names who asked for it; open a new one"
            )
        from services.finding_exception_service import approval_expiry_problem

        problem = approval_expiry_problem(exception)
        if problem is not None:
            raise ApprovalSubjectState(problem)

    async def apply(
        self,
        session: AsyncSession,
        actor: CurrentUser,
        scope: SubjectScope,
        subject: Any,
        row: TransitionApproval,
        *,
        approve: bool,
        note: str | None,
        now: datetime,
    ) -> None:
        exception = cast(FindingException, subject)
        if approve:
            await _refuse_secondary_exception(session, exception, scope)
            exception.status = EXCEPTION_ACTIVE_STATUS
            exception.approver_user_id = actor.id
            exception.approved_at = now
            from services.finding_exception_service import LockBudgetSpent, apply_approval

            try:
                await apply_approval(session, exception, actor_id=actor.id)
            except LockBudgetSpent as exc:
                raise ApprovalSubjectBusy("an upload is being judged; try again shortly") from exc
            return
        reason = (note or "").strip()
        if not reason:
            raise ApprovalNoteRequired("rejecting an exception needs a reason")
        exception.status = "rejected"
        exception.reject_reason = reason[:_REJECT_REASON_MAX]
        exception.closed_at = now
        exception.closed_by_user_id = actor.id


_SUBJECTS: dict[ApprovalSubjectKind, _Subject] = {
    "security_finding": _SecurityFindingSubject(),
    "hold": _HoldSubject(),
    "exception": _ExceptionSubject(),
}


async def _sca_scope(session: AsyncSession, finding_id: uuid.UUID) -> SubjectScope | None:
    found = (
        await session.execute(
            select(Project.id, Project.group_id)
            .join(Scan, Scan.project_id == Project.id)
            .join(VulnerabilityFinding, VulnerabilityFinding.scan_id == Scan.id)
            .where(VulnerabilityFinding.id == finding_id)
        )
    ).first()
    if found is None:
        return None
    return SubjectScope("sca_finding", finding_id, found[1], found[0], None)


async def _scope_of(session: AsyncSession, row: TransitionApproval) -> SubjectScope | None:
    kind = subject_kind_of(row)
    subject_id = _subject_id(row, kind)
    if kind == "sca_finding":
        return await _sca_scope(session, subject_id)
    return await _SUBJECTS[kind].scope(session, subject_id)


async def describe(session: AsyncSession, row: TransitionApproval) -> ApprovalView:
    """The row with its kind and derived group, as the API reports it."""
    scope = await _scope_of(session, row)
    if scope is None:
        # Every subject FK is RESTRICT or CASCADE, so a row outliving its
        # subject cannot happen; answer as for a missing row if it ever does.
        raise ApprovalNotFound(f"approval {row.id} not found")
    return ApprovalView(row, scope.kind, scope.group_id, scope.project_id)


# ---------------------------------------------------------------------------
# Shared flow
# ---------------------------------------------------------------------------


async def _hide(
    session: AsyncSession,
    actor: CurrentUser,
    scope: SubjectScope,
    *,
    resource_id: uuid.UUID,
    message: str,
) -> None:
    await assert_team_access(
        session,
        actor,
        scope.group_id,
        log=log,
        resource="transition_approval",
        resource_id=str(resource_id),
        deny=lambda: ApprovalNotFound(message),
    )


async def _lock(session: AsyncSession, scope: SubjectScope, model: type[Any]) -> Any:
    """The judgment lock when the subject has one key, then the subject row.

    ``lock_timeout`` is set first and bounds every lock taken after it in the
    transaction, the row locks included. A path-pattern exception may span
    gates and a group rule spans projects, so they have no single key; only
    their own row would be locked; since 2a-11 an exception takes the
    judgment lock of every pair it reaches first, in sorted order, so the row
    and the project row are never held while waiting for a judgment lock.
    """
    timeout = security_finding_api_lock_timeout_seconds()
    await session.execute(select(func.set_config("lock_timeout", f"{timeout * 1000}ms", True)))
    if model is FindingException:
        # Every pair the exception reaches, sorted, before any row: the order
        # of the ingest and of a baseline source change (2a-11, S2).
        from services.finding_exception_service import LockBudgetSpent, lock_pairs_first

        try:
            await lock_pairs_first(session, scope.subject_id, time.monotonic() + timeout)
        except LockBudgetSpent as exc:
            raise ApprovalSubjectBusy("an upload is being judged; try again shortly") from exc
    elif scope.project_id is not None and scope.check_type is not None:
        await acquire_judgment_lock_async(
            session, scope.project_id, scope.check_type, timeout_seconds=timeout
        )
    return (
        await session.execute(
            select(model)
            .where(model.id == scope.subject_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _group_under_lock(session: AsyncSession, scope: SubjectScope) -> tuple[uuid.UUID, bool]:
    """The subject's group, and whether its project is archived, read again
    once its row is locked.

    The project row is read ``FOR SHARE`` so a move to another group or an
    archiving waits for this transaction instead of landing between the check
    and the write. A group rule's group is a column of the exception row,
    already locked; it has no project to archive.
    """
    group_id: uuid.UUID | None
    archived = False
    if scope.project_id is not None:
        group_id, archived_at = (
            await session.execute(
                select(Project.group_id, Project.archived_at)
                .where(Project.id == scope.project_id)
                .with_for_update(read=True)
            )
        ).one()
        archived = archived_at is not None
    else:
        group_id = (
            await session.execute(
                select(FindingException.group_id).where(FindingException.id == scope.subject_id)
            )
        ).scalar_one()
    assert isinstance(group_id, uuid.UUID)
    return group_id, archived


async def _rescope_under_lock(
    session: AsyncSession, actor: CurrentUser, scope: SubjectScope, check: Any
) -> tuple[SubjectScope, bool]:
    """Re-run the permission checks if the group moved while waiting for the lock.

    The checks before the lock read the group without holding anything; a
    project moved meanwhile is answered as the group it is in now. Also
    returns whether the subject's project is archived now.
    """
    group_id, archived = await _group_under_lock(session, scope)
    if group_id == scope.group_id:
        return scope, archived
    fresh = SubjectScope(scope.kind, scope.subject_id, group_id, scope.project_id, scope.check_type)
    await check(fresh)
    return fresh, archived


_ARCHIVED = "the project is archived; its findings and holds do not change"


def _is_lock_timeout(exc: DBAPIError) -> bool:
    """A lock wait that ran out, or a deadlock PostgreSQL broke by failing
    this transaction: both answer 503 ``subject_busy``."""
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None) in _BUSY_SQLSTATES


async def _reachable(session: AsyncSession, rules: _Subject, scope: SubjectScope) -> bool:
    """The subject answers: the findings workflow is on (R8), or the subject
    is one that answers without it (a package finding of a cut-over pair)."""
    return security_finding_states_enabled() or await rules.reachable_while_off(session, scope)


async def _decider_role(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> str:
    """403 unless the caller administers ``group_id``: the role on that group,
    cascade-aware, not the principal's role map. Returns it."""
    from services.security_check_access import effective_project_role

    role = await effective_project_role(session, actor, group_id)
    if role is None or not _has_team_admin(actor, group_id, role=role):
        raise ApprovalForbidden(
            "deciding a request requires role >= team_admin in the subject's group"
        )
    return role


async def request_approval(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    kind: ApprovalSubjectKind,
    subject_id: uuid.UUID,
    target_status: str,
    justification: str,
    revocation_confirmed: bool = False,
) -> ApprovalView:
    """Open a request on any subject. The subject does not change.

    ``revocation_confirmed``: for a secret finding asked to become ``fixed``,
    the asker confirms the credential was revoked; the justification says how.
    """
    if kind == "sca_finding":
        row = await sca.request_transition(
            session,
            actor,
            finding_id=subject_id,
            target_status=target_status,
            justification=justification,
        )
        return await describe(session, row)

    label = f"{kind.replace('_', ' ')} {subject_id}"
    missing = f"{label} not found"
    subject_rules = _SUBJECTS[kind]
    scope = await subject_rules.scope(session, subject_id)
    if scope is None or not await _reachable(session, subject_rules, scope):
        raise ApprovalNotFound(missing)
    await _hide(session, actor, scope, resource_id=subject_id, message=missing)
    role = await assert_may_request(session, actor, scope.group_id)
    subject_rules.check_request_grade(actor, scope, target_status, role)

    async def permitted(fresh: SubjectScope) -> None:
        nonlocal role
        await _hide(session, actor, fresh, resource_id=subject_id, message=missing)
        role = await assert_may_request(session, actor, fresh.group_id)
        subject_rules.check_request_grade(actor, fresh, target_status, role)

    try:
        subject = await _lock(session, scope, subject_rules.model)
        scope, archived = await _rescope_under_lock(session, actor, scope, permitted)
        if archived and subject_rules.refuses_archived:
            raise ApprovalSubjectState(_ARCHIVED)
        await subject_rules.check_request(
            session,
            scope,
            subject,
            actor,
            target_status,
            justification,
            role=role,
            revocation_confirmed=revocation_confirmed,
        )
        row = TransitionApproval(
            team_id=scope.group_id,
            target_status=target_status,
            justification=justification,
            requested_by_user_id=actor.id,
            state="pending",
        )
        setattr(row, TRANSITION_APPROVAL_SUBJECT_COLUMNS[kind], subject_id)
        # Before the flush: the listener builds the audit row from the
        # context at flush time.
        bind_audit_team(scope.group_id)
        session.add(row)
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        if not _is_open_request_conflict(exc):
            raise
        raise already_open(label) from exc
    except DBAPIError as exc:
        await session.rollback()
        if _is_lock_timeout(exc):
            raise ApprovalSubjectBusy("an upload is being judged; try again shortly") from exc
        raise
    except BaseException:
        # Release the locks now rather than when the request's session closes.
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(row)
    log.info(
        "transition_approval_requested",
        subject_kind=kind,
        subject_id=str(subject_id),
        target_status=target_status,
    )
    return ApprovalView(row, kind, scope.group_id, scope.project_id)


async def decide_approval(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    approval_id: uuid.UUID,
    approve: bool,
    note: str | None,
) -> ApprovalView:
    """Approve or reject a request of any kind, as somebody allowed to."""
    missing = f"approval {approval_id} not found"
    row = (
        await session.execute(
            select(TransitionApproval).where(TransitionApproval.id == approval_id)
        )
    ).scalar_one_or_none()
    if row is None:
        raise ApprovalNotFound(missing)
    kind = subject_kind_of(row)
    if kind == "sca_finding":
        decided = await sca.decide_and_apply(
            session, actor, approval_id=approval_id, approve=approve, note=note
        )
        return await describe(session, decided)

    subject_rules = _SUBJECTS[kind]
    scope = await subject_rules.scope(session, _subject_id(row, kind))
    if scope is None or not await _reachable(session, subject_rules, scope):
        raise ApprovalNotFound(missing)
    await _hide(session, actor, scope, resource_id=approval_id, message=missing)
    role = await _decider_role(session, actor, scope.group_id)
    if row.requested_by_user_id is not None and row.requested_by_user_id == actor.id:
        raise ApprovalSelfDecision(
            "the person who asked for this change cannot be the one who approves it"
        )
    await subject_rules.check_decider(session, actor, scope)

    async def permitted(fresh: SubjectScope) -> None:
        nonlocal role
        await _hide(session, actor, fresh, resource_id=approval_id, message=missing)
        role = await _decider_role(session, actor, fresh.group_id)

    try:
        subject = await _lock(session, scope, subject_rules.model)
        scope, archived = await _rescope_under_lock(session, actor, scope, permitted)
        # Again under the lock: who the kind excludes is read from rows (a
        # hold's key designation, its target's retirement) that may have
        # changed while the decision waited, as the direct release reads them.
        await subject_rules.check_decider(session, actor, scope)
        locked = (
            await session.execute(
                select(TransitionApproval)
                .where(TransitionApproval.id == approval_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one()
        if locked.state != "pending":
            raise ApprovalAlreadyDecided(f"approval {approval_id} was already {locked.state}")
        if locked.requested_by_user_id is None:
            raise ApprovalForbidden("this request no longer names who asked for it; open a new one")
        if approve:
            # Rejecting stays possible: it changes only the request.
            if archived and subject_rules.refuses_archived:
                raise ApprovalSubjectState(_ARCHIVED)
            await subject_rules.check_approvable(
                actor=actor, session=session, scope=scope, subject=subject, row=locked, role=role
            )
        else:
            subject_rules.check_rejectable(subject)
        now = datetime.now(tz=UTC)
        locked.state = "approved" if approve else "rejected"
        locked.decided_by_user_id = actor.id
        locked.decision_note = note
        locked.decided_at = now
        await subject_rules.apply(
            session, actor, scope, subject, locked, approve=approve, note=note, now=now
        )
        if approve:
            locked.applied_at = now
        bind_audit_team(scope.group_id)
        await session.flush()
    except DBAPIError as exc:
        await session.rollback()
        if _is_lock_timeout(exc):
            raise ApprovalSubjectBusy("an upload is being judged; try again shortly") from exc
        raise
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    await session.refresh(locked)
    log.info(
        "transition_approval_decided",
        approval_id=str(approval_id),
        subject_kind=kind,
        state=locked.state,
    )
    return ApprovalView(locked, kind, scope.group_id, scope.project_id)


async def list_pending(session: AsyncSession, actor: CurrentUser) -> list[ApprovalView]:
    """The queue of every kind, oldest first, scoped by each subject's group.

    The group of each row is derived in the query from its subject, so the
    scope follows a project that moved. A super admin sees what their reach
    allows (every row on a normal deployment, demo groups on the public demo)
    in addition to their memberships, as before.
    """
    team_ids = list(actor.team_ids)
    if not team_ids and not actor.is_superuser:
        return []

    sca_project = aliased(Project)
    finding_project = aliased(Project)
    hold_project = aliased(Project)
    exception_project = aliased(Project)
    group_expr = func.coalesce(
        sca_project.group_id,
        finding_project.group_id,
        hold_project.group_id,
        exception_project.group_id,
        FindingException.group_id,
    )
    project_expr = func.coalesce(
        sca_project.id,
        SecurityFinding.project_id,
        SecurityFindingHold.project_id,
        FindingException.project_id,
    )
    # The scan row the Vulnerabilities tab opens for an identity row: the
    # one on the latest scan that saw it (ix_vuln_findings_security_finding_id).
    linked = aliased(VulnerabilityFinding)
    latest_linked = (
        select(linked.id)
        .where(linked.security_finding_id == SecurityFinding.id)
        .order_by(linked.created_at.desc(), linked.id.desc())
        .limit(1)
        .correlate(SecurityFinding)
        .scalar_subquery()
    )
    stmt = (
        select(
            TransitionApproval,
            group_expr,
            project_expr,
            func.coalesce(
                scan_gate(Scan.kind),
                SecurityFinding.check_type,
                SecurityFindingHold.check_type,
                FindingException.check_type,
            ),
            func.coalesce(VulnerabilityFinding.id, latest_linked),
            func.coalesce(
                Vulnerability.external_id,
                SecurityFinding.vulnerability_ref,
                SecurityFinding.rule_id,
                FindingException.rule_id,
            ),
            func.coalesce(ComponentVersion.purl_with_version, SecurityFinding.package_purl),
            SecurityFinding.location_uri,
            func.coalesce(
                sql_cast(Vulnerability.severity, Text), sql_cast(SecurityFinding.severity, Text)
            ),
        )
        .outerjoin(VulnerabilityFinding, VulnerabilityFinding.id == TransitionApproval.finding_id)
        .outerjoin(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
        .outerjoin(
            ComponentVersion, ComponentVersion.id == VulnerabilityFinding.component_version_id
        )
        .outerjoin(Scan, Scan.id == VulnerabilityFinding.scan_id)
        .outerjoin(sca_project, sca_project.id == Scan.project_id)
        .outerjoin(SecurityFinding, SecurityFinding.id == TransitionApproval.security_finding_id)
        .outerjoin(finding_project, finding_project.id == SecurityFinding.project_id)
        .outerjoin(SecurityFindingHold, SecurityFindingHold.id == TransitionApproval.hold_id)
        .outerjoin(hold_project, hold_project.id == SecurityFindingHold.project_id)
        .outerjoin(FindingException, FindingException.id == TransitionApproval.exception_id)
        .outerjoin(exception_project, exception_project.id == FindingException.project_id)
        .where(TransitionApproval.state == "pending")
    )
    if not security_finding_states_enabled():
        # SCA requests, of either kind: a request on a package finding of a
        # cut-over pair names its identity row (unit 2b-08c).
        stmt = stmt.where(
            or_(
                TransitionApproval.finding_id.is_not(None),
                and_(
                    SecurityFinding.check_type.in_(PACKAGE_CHECK_TYPES),
                    cut_over_condition(SecurityFinding.project_id, SecurityFinding.check_type),
                ),
            )
        )

    # The helper is typed for a mapped column; any column expression works.
    visible = group_scoped_subquery_predicate(cast(Any, group_expr), team_ids)
    if actor.is_superuser:
        # The flag alone, not the derived role, decides who gets the
        # administrator view here, as it did before.
        reach = super_admin_group_filter(actor, group_expr)
        if reach is not None:
            visible = or_(visible, reach)
    stmt = stmt.where(visible).order_by(TransitionApproval.created_at.asc())

    views: list[ApprovalView] = []
    for (
        row,
        group_id,
        project_id,
        check_type,
        vulnerability_finding_id,
        subject_ref,
        package_purl,
        location,
        severity,
    ) in (await session.execute(stmt)).all():
        details = ApprovalSubjectDetails(
            check_type=check_type,
            vulnerability_finding_id=vulnerability_finding_id,
            subject_ref=subject_ref,
            subject_package_purl=package_purl,
            subject_location=location,
            severity=severity,
        )
        views.append(ApprovalView(row, subject_kind_of(row), group_id, project_id, details))
    return views


async def security_findings_with_open_approval(
    session: AsyncSession, finding_ids: list[uuid.UUID]
) -> set[uuid.UUID]:
    """Which of these findings have a pending status request of their own.

    The hold release (2a-10) leaves them in the hold (R7): resolving a finding
    while a request on it waits would decide that request's question for it.
    Call under the judgment lock; requests take it too, so none can appear
    between this read and the release. The release reads the same thing on
    its sync session (:func:`services.security_finding_holds.
    open_approval_finding_ids`).
    """
    from services.security_finding_holds import open_approval_finding_ids

    return await session.run_sync(lambda sync: open_approval_finding_ids(sync, finding_ids))
