# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Changes a person makes to security findings (stage 2a, unit 2a-09).

A status transition (one finding, or a bounded batch), the assignee and
ticket, and a ticket status check. The rules of a transition are
:mod:`services.security_finding_transition` (the SCA workflow, plus the
gate's ban list and a secret's revocation confirmation); this module holds the
order of the answers, the locks and the writes.

Answer order, the same for every route here and the order of 2a-07 and 2a-08:
``SECURITY_FINDING_STATES_ENABLED`` off (404) before anything is read; the
project not visible (404) or a role below developer (403); the finding not in
the project (404); a target that needs a Team Admin (403); and only then the
state: an archived project (409), ``expected_status`` that no longer holds
(409), a finding without a status (409), a gate whose uploads are the
secondary source (409, unit 2a-10), the transition itself (422).

Locks (plan revision 1, R5): every write takes the ``(project_id,
check_type)`` judgment lock of each gate it touches, in a fixed order, then
reads its finding rows ``FOR UPDATE``, in id order. That is the order the
ingest takes them, so the two never wait on each other in opposite orders. The
wait is bounded (:func:`core.config.security_finding_api_lock_timeout_seconds`)
and answers 503 with ``Retry-After``. The project row is then read ``FOR
SHARE`` so a move to another group or an archive waits for the write; a
project that moved while the request waited is authorized again.

Audit (R13): ``security_findings`` is outside the audit listener, so every
change writes one explicit audit row here, through
:func:`core.audit.mask_sensitive_columns` (which redacts ``ticket_url`` and
``scan_target``). A request that changes nothing writes none.

Package findings (units 2b-08a, 2b-17, D2b-23): an ``sca`` or ``container``
finding carries a person's verdict (``verdict_status``) beside its lifecycle (``status``). A
transition of such a row is checked from ``coalesce(verdict_status, 'new')``
(so a pull-request-only finding and an automatically resolved one take a
verdict too, and none is "outside the workflow"), ``expected_status`` is
compared with that, and the write goes through the verdict accessor
(:func:`services.sca_verdict.write_held_verdicts`): the verdict always, the
lifecycle only on a tracked row that is not automatically resolved.

Statement count: a batch runs a fixed number of statements whatever its size:
the lock keys, at most one lock per gate, the project, the rows, at most two
updates (secrets and the rest write different revocation columns) and one
audit insert.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Collection, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from typing import Any

import structlog
from sqlalchemy import and_, exists, func, insert, literal, or_, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team, get_audit_context, mask_sensitive_columns
from core.config import (
    security_finding_api_lock_timeout_seconds,
    security_finding_states_enabled,
)
from core.security import CurrentUser, _has_at_least
from models import (
    AuditLog,
    Project,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityFinding,
    Team,
)
from models.security_finding_vocab import PACKAGE_CHECK_TYPES
from schemas.security_finding_read import SecurityFindingDetail
from services import security_finding_read_service as reads
from services.assignee import is_assignable_to_team
from services.finding_episodes import SOURCE_PERSON, EpisodeEvent, record_episodes
from services.gate_policy_service import statuses_requiring_approval
from services.sca_verdict import (
    VerdictChange,
    current_verdict,
    verdict_token_bump,
    write_held_verdicts,
)
from services.scan_service import normalize_ref
from services.security_check_baseline_source import (
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_check_ingest_service import (
    _JUDGMENT_LOCK_SQL,
    _judgment_lock_params,
)
from services.security_check_project_access import (
    EVIDENCE_MIN_ROLE,
    MANAGE_MIN_ROLE,
    ProjectAccess,
    authorize_project,
)
from services.security_check_project_errors import (
    FindingApprovalRequired,
    FindingAssignmentInvalid,
    FindingBusy,
    FindingNoTicket,
    FindingNotInProject,
    FindingOutsideWorkflow,
    FindingSecondarySource,
    FindingSelectionInvalid,
    FindingsProjectArchived,
    FindingStatusChanged,
    FindingTicketChanged,
    FindingTransitionForbidden,
    InvalidRef,
    SecurityFindingsDisabled,
)
from services.security_finding_sla import is_open
from services.security_finding_transition import (
    MIN_JUSTIFICATION_LEN,
    SECRET_CHECK_TYPE,
    JustificationTooThin,
    TransitionRefused,
    assert_reason,
    assert_transition,
    is_secret,
    resolution_after,
)
from services.ticket_status_service import TicketStatusRefreshResult, check_ticket
from services.vulnerability_service import (
    STATUS_REQUIRES_JUSTIFICATION,
    STATUS_REQUIRES_TEAM_ADMIN,
    VulnerabilityAssignmentInvalid,
    _validate_ticket_url,
)

log = structlog.get_logger("services.security_finding_write")

F = SecurityFinding

#: Lowest role that changes findings, the same as the SCA status change.
WRITE_MIN_ROLE = EVIDENCE_MIN_ROLE

#: Most findings one bulk call changes, the SCA bulk cap. A secret selection
#: matching more is refused rather than cut.
BULK_MAX = 200

#: Fields the assignment PATCH writes. ``due_on`` is not one: the gate SLA
#: (unit 2a-12) computes it.
ASSIGNMENT_FIELDS: frozenset[str] = frozenset({"assignee_user_id", "ticket_url", "ticket_key"})

#: Postgres SQLSTATE for ``lock_timeout`` expiring.
_LOCK_NOT_AVAILABLE = "55P03"

AUDIT_TABLE = "security_findings"


# ---------------------------------------------------------------------------
# Shared steps
# ---------------------------------------------------------------------------


async def _authorize(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> ProjectAccess:
    if not security_finding_states_enabled():
        raise SecurityFindingsDisabled()
    return await authorize_project(session, actor, project_id, minimum_role=WRITE_MIN_ROLE)


async def secondary_gates(
    session: AsyncSession, project_id: uuid.UUID, check_types: Sequence[str]
) -> set[str]:
    """Which of these gates of the project take their baseline from the
    portal's own scan, so that their uploaded findings are the secondary
    source (unit 2a-13's rule, :func:`services.security_check_baseline_source.
    is_secondary_source`). A person changes neither their status nor their
    holds (unit 2a-10). Read under the judgment lock: a change of the source
    takes it too."""
    from services.security_check_baseline_source import is_secondary_source

    gates = sorted(set(check_types))
    return await session.run_sync(
        lambda sync: {gate for gate in gates if is_secondary_source(sync, project_id, gate)}
    )


async def secondary_rows(
    session: AsyncSession, project_id: uuid.UUID, finding_ids: Collection[uuid.UUID]
) -> set[uuid.UUID]:
    """The findings among ``finding_ids`` that belong to the secondary source,
    by the row (unit 2b-11,
    :func:`services.security_check_baseline_source.row_secondary_condition`):
    on a gate whose uploads are secondary every upload's finding, and on a
    pair the portal's own scan judges only a row no portal scan has seen. A
    person changes neither their status nor their holds (unit 2a-10). One
    statement, read under the judgment lock (a change of the source and a
    cutover take it too)."""
    if not finding_ids:
        return set()
    return set(
        (
            await session.execute(
                select(F.id).where(
                    F.id.in_(sorted(set(finding_ids))),
                    F.project_id == project_id,
                    row_secondary_condition(project_id),
                )
            )
        ).scalars()
    )


def package_gates(check_types: Collection[str]) -> frozenset[str]:
    """The package gates among ``check_types``: their findings carry a
    person's verdict in ``verdict_status`` (units 2b-08a, 2b-17), written
    through the verdict accessor."""
    return frozenset(gate for gate in check_types if gate in PACKAGE_CHECK_TYPES)


def current_status(row: SecurityFinding, cut_over: Collection[str]) -> str | None:
    """The status a person's transition of ``row`` is checked from: on a
    package finding the person's verdict,
    ``coalesce(verdict_status, 'new')`` (D2b-23); on any other finding its
    status, NULL outside the workflow."""
    if row.check_type in cut_over:
        return current_verdict(row.verdict_status)
    return row.status


def _is_group_admin(access: ProjectAccess) -> bool:
    return _has_at_least(access.role, MANAGE_MIN_ROLE)


async def _finding_in_project(
    session: AsyncSession, project_id: uuid.UUID, finding_id: uuid.UUID
) -> SecurityFinding:
    found = (
        await session.execute(
            select(F).where(
                F.id == finding_id,
                F.project_id == project_id,
                ~portal_observation_condition(project_id),
            )
        )
    ).scalar_one_or_none()
    if found is None:
        raise FindingNotInProject()
    return found


def _assert_grade(access: ProjectAccess, target: str) -> None:
    if target in STATUS_REQUIRES_TEAM_ADMIN and not _is_group_admin(access):
        raise FindingTransitionForbidden(
            f"transitioning a finding to {target!r} requires role >= group_admin"
        )


def _assert_not_archived(access: ProjectAccess) -> None:
    if access.project.archived_at is not None:
        raise FindingsProjectArchived()


def _is_lock_timeout(exc: DBAPIError) -> bool:
    return getattr(getattr(exc, "orig", None), "sqlstate", None) == _LOCK_NOT_AVAILABLE


@asynccontextmanager
async def _writing(session: AsyncSession) -> AsyncIterator[None]:
    """Roll back on any failure so the locks go now, and turn a lock wait that
    ran out into :class:`FindingBusy`."""
    try:
        yield
    except DBAPIError as exc:
        await session.rollback()
        if _is_lock_timeout(exc):
            raise FindingBusy() from exc
        raise
    except BaseException:
        await session.rollback()
        raise


_DEADLINE_KEY = "security_finding_lock_deadline"


async def _lock_budget(session: AsyncSession) -> None:
    """Set ``lock_timeout`` to what is left of the request's one deadline.

    Called before every lock a write takes (each gate's judgment lock, the
    project row, the finding rows), so a write spanning several gates waits
    at most :func:`security_finding_api_lock_timeout_seconds` in total, not
    that long per lock. Raises :class:`FindingBusy` once the time is spent.
    """
    deadline = session.info.get(_DEADLINE_KEY)
    if deadline is None:
        deadline = time.monotonic() + security_finding_api_lock_timeout_seconds()
        session.info[_DEADLINE_KEY] = deadline
    left_ms = int((deadline - time.monotonic()) * 1000)
    if left_ms <= 0:
        raise FindingBusy()
    await session.execute(select(func.set_config("lock_timeout", f"{left_ms}ms", True)))


async def _lock(
    session: AsyncSession,
    actor: CurrentUser,
    access: ProjectAccess,
    check_types: Sequence[str],
) -> ProjectAccess:
    """The judgment lock of each gate, then the project row ``FOR SHARE``.

    Returns the access as it is under the lock: a project that moved to
    another group while the request waited is authorized again (404 or 403
    for a caller who lost it), and an archived one refuses (409). All locks
    share one deadline (:func:`_lock_budget`), set before the first.
    """
    project_id = access.project.id
    session.info.pop(_DEADLINE_KEY, None)
    for check_type in sorted(set(check_types)):
        await _lock_budget(session)
        await session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))
    await _lock_budget(session)
    group_id, archived_at = (
        await session.execute(
            select(Project.group_id, Project.archived_at)
            .where(Project.id == project_id)
            .with_for_update(read=True)
        )
    ).one()
    if group_id != access.project.group_id:
        session.expire(access.project)
        access = await authorize_project(session, actor, project_id, minimum_role=WRITE_MIN_ROLE)
    if archived_at is not None:
        raise FindingsProjectArchived()
    bind_audit_team(group_id)
    return access


async def _rows_for_update(
    session: AsyncSession, project_id: uuid.UUID, finding_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, SecurityFinding]:
    await _lock_budget(session)
    rows = await session.execute(
        select(F)
        .where(
            F.id.in_(list(finding_ids)),
            F.project_id == project_id,
            ~portal_observation_condition(project_id),
        )
        .order_by(F.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return {row.id: row for row in rows.scalars()}


def _json(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def audit_row(
    *,
    actor_id: uuid.UUID | None,
    group_id: uuid.UUID,
    finding_id: uuid.UUID,
    reason: str,
    changed: dict[str, Any],
    previous: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    """One explicit audit row for one change of one finding (R13).

    ``changed`` and ``previous`` are masked separately, so a column the
    redaction knows (``ticket_url``, ``scan_target``) is redacted on both
    sides; a ``previous_ticket_url`` key would pass it by.
    """
    ctx = get_audit_context()
    diff = {
        "reason": reason,
        **context,
        **mask_sensitive_columns(changed),
        "previous": mask_sensitive_columns(previous),
    }
    return {
        "id": uuid.uuid4(),
        "actor_user_id": actor_id,
        "group_id": group_id,
        "action": "update",
        "target_table": AUDIT_TABLE,
        "target_id": str(finding_id),
        "request_id": ctx.get("request_id"),
        "ip": ctx.get("ip"),
        "user_agent": ctx.get("user_agent"),
        "diff": {
            key: (
                {k: _json(v) for k, v in value.items()} if isinstance(value, dict) else _json(value)
            )
            for key, value in diff.items()
        },
    }


async def _insert_audit(session: AsyncSession, rows: list[dict[str, Any]]) -> None:
    if rows:
        await session.execute(insert(AuditLog), rows)


# ---------------------------------------------------------------------------
# Transitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TransitionSpec:
    """One transition, applied to every finding of a write."""

    target: str
    justification: str | None
    analyst_id: uuid.UUID
    #: Who confirmed a secret's revocation and when (a request's asker and
    #: the time they asked, on the approval path).
    confirmed_by: uuid.UUID | None
    confirmed_at: datetime | None = None
    approval_id: uuid.UUID | None = None


async def write_transitions(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    group_id: uuid.UUID,
    rows: Sequence[SecurityFinding],
    spec: TransitionSpec,
    now: datetime,
    actor_id: uuid.UUID,
) -> int:
    """Move ``rows`` (locked ``FOR UPDATE`` by the caller, rules checked) to
    ``spec.target`` and write one audit row each. Raises if a row's status is
    not the one read under the lock.

    The direct, the bulk and the approval path all write through here, so the
    same transition means the same columns whichever way it came. A package
    finding is written through the verdict accessor (module docstring); its rows are
    checked from :func:`current_status`.
    """
    if not rows:
        return 0
    justification = spec.justification.strip() if spec.justification else None
    cut = package_gates({row.check_type for row in rows})
    written = 0
    for gate in sorted(cut):
        verdicts = await write_held_verdicts(
            session,
            project_id=project_id,
            check_type=gate,
            group_id=group_id,
            findings=[row for row in rows if row.check_type == gate],
            change=VerdictChange(
                target=spec.target,
                analyst_id=spec.analyst_id,
                justification=justification,
                actor_id=actor_id,
                approval_id=spec.approval_id,
                confirmed_by=spec.confirmed_by if spec.approval_id is not None else None,
            ),
            now=now,
        )
        written += sum(1 for verdict in verdicts if verdict.changed)
    rows = [row for row in rows if row.check_type not in cut]
    groups: dict[Any, list[SecurityFinding]] = {}
    for row in rows:
        resolution = resolution_after(
            target=spec.target,
            secret=is_secret(row.check_type, row.secret_category),
            now=now,
            confirmed_by=spec.confirmed_by,
            confirmed_at=spec.confirmed_at,
            note=justification,
            resolved_at=row.resolved_at,
            resolution_context=row.resolution_context,
        )
        groups.setdefault(resolution, []).append(row)

    audit: list[dict[str, Any]] = []
    expected = written + len(rows)
    for resolution, members in groups.items():
        values: dict[str, Any] = {
            "status": spec.target,
            "analyst_user_id": spec.analyst_id,
            "analyzed_at": now,
            "updated_at": now,
            # A person's change: the If-Match token of the finding layer moves
            # with it (unit 2b-10e; tests/unit/test_verdict_token_sites.py).
            "verdict_changed_at": verdict_token_bump(now),
            "resolved_at": resolution.resolved_at,
            "resolution_context": resolution.resolution_context,
            "revocation_confirmed_at": resolution.revocation_confirmed_at,
            "revocation_confirmed_by_user_id": resolution.revocation_confirmed_by_user_id,
            "revocation_note": resolution.revocation_note,
        }
        if justification is not None:
            values["analysis_justification"] = justification
        sources = sorted({row.status for row in members if row.status is not None})
        result = await session.execute(
            update(F)
            .where(
                F.id.in_([row.id for row in members]),
                F.project_id == project_id,
                F.status.in_(sources),
            )
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        written += int(result.rowcount)
        for row in members:
            changed = {
                "status": spec.target,
                "resolved_at": resolution.resolved_at,
                "resolution_context": resolution.resolution_context,
                "revocation_confirmed_at": resolution.revocation_confirmed_at,
                "revocation_confirmed_by_user_id": resolution.revocation_confirmed_by_user_id,
                "revocation_note": resolution.revocation_note,
            }
            if justification is not None:
                changed["analysis_justification"] = justification
            audit.append(
                audit_row(
                    actor_id=actor_id,
                    group_id=group_id,
                    finding_id=row.id,
                    reason="security_finding_status_changed",
                    changed=changed,
                    previous={
                        "status": row.status,
                        "resolved_at": row.resolved_at,
                        "resolution_context": row.resolution_context,
                        "revocation_confirmed_at": row.revocation_confirmed_at,
                        "revocation_confirmed_by_user_id": row.revocation_confirmed_by_user_id,
                        "revocation_note": row.revocation_note,
                        "analysis_justification": row.analysis_justification,
                    },
                    context={
                        "project_id": project_id,
                        "check_type": row.check_type,
                        "rule_id": row.rule_id,
                        "approval_id": spec.approval_id,
                    },
                )
            )
    if written != expected:
        raise RuntimeError(
            f"security finding status changed under the lock ({written} of {expected} written)"
        )
    await _insert_audit(session, audit)
    # Stage 5-01a: the episode record, in this transaction. ``rows`` hold the
    # state read under the lock (the update above does not refresh them).
    await session.run_sync(
        record_episodes,
        [
            EpisodeEvent(
                finding_id=row.id,
                was_open=is_open(row.check_type, row.status, row.resolved_at),
                source=SOURCE_PERSON,
                at=now,
            )
            for row in rows
        ],
    )
    # Stage 3-06: the stage 2a gates' moved rows get their stored priority
    # now if they had none. A package gate's rows were recomputed in the
    # verdict accessor (write_held_verdicts above) and are skipped here; the
    # ``rows`` left at this point hold none, and the check keeps it so.
    from services.finding_priority_store import recompute_in_transaction

    moved: dict[str, list[uuid.UUID]] = {}
    for row in rows:
        if row.check_type in PACKAGE_CHECK_TYPES:
            continue
        moved.setdefault(row.check_type, []).append(row.id)
    for gate, ids in sorted(moved.items()):
        await session.run_sync(
            partial(
                recompute_in_transaction,
                project_id=project_id,
                check_type=gate,
                finding_ids=sorted(ids),
                cause="status_write",
            )
        )
    # Stage 4 (4-13): a status a person set moves what the gates count.
    from services.gate_verdict_triggers import request_reevaluation_after_commit

    request_reevaluation_after_commit(session, [project_id], cause="status_write")
    return written


@dataclass(frozen=True)
class TransitionOutcome:
    """A finding moved (or already there), or a request for a second person."""

    detail: SecurityFindingDetail | None = None
    #: :class:`services.finding_approval_service.ApprovalView` when the policy
    #: gives the target to two people.
    approval: Any = None


async def transition_finding(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    *,
    target: str,
    justification: str | None,
    expected_status: str | None,
    revocation_confirmed: bool,
) -> TransitionOutcome:
    """Move one finding, or open a request when the policy names the target."""
    access = await _authorize(session, actor, project_id)
    finding = await _finding_in_project(session, project_id, finding_id)
    _assert_grade(access, target)
    _assert_not_archived(access)

    if target in await statuses_requiring_approval(session, project_id):
        return await _request_instead(
            session,
            actor,
            project_id,
            finding,
            target=target,
            justification=justification,
            expected_status=expected_status,
            revocation_confirmed=revocation_confirmed,
            cut_over=package_gates([finding.check_type]),
        )

    changed = False
    policy_changed = False
    async with _writing(session):
        access = await _lock(session, actor, access, [finding.check_type])
        locked = (await _rows_for_update(session, project_id, [finding_id])).get(finding_id)
        if locked is None:
            # Retention removed it while the request waited.
            raise FindingNotInProject()
        cut = package_gates([locked.check_type])
        _assert_state(locked, expected_status, cut)
        if finding_id in await secondary_rows(session, project_id, [finding_id]):
            raise FindingSecondarySource(locked.check_type)
        # The policy read before the lock may be stale: a status given to two
        # people meanwhile becomes a request, as if it had been so all along.
        policy_changed = target in await statuses_requiring_approval(session, project_id)
        current = current_status(locked, cut)
        assert current is not None
        previous = current
        if policy_changed:
            await session.rollback()
        elif current != target:
            assert_transition(
                check_type=locked.check_type,
                current=current,
                target=target,
                is_group_admin=_is_group_admin(access),
            )
            assert_reason(
                target=target,
                justification=justification,
                secret=is_secret(locked.check_type, locked.secret_category),
                revocation_confirmed=revocation_confirmed,
            )
            await write_transitions(
                session,
                project_id=project_id,
                group_id=access.project.group_id,
                rows=[locked],
                spec=TransitionSpec(
                    target=target,
                    justification=justification,
                    analyst_id=actor.id,
                    confirmed_by=actor.id,
                ),
                now=datetime.now(tz=UTC),
                actor_id=actor.id,
            )
            changed = True
        if not policy_changed:
            await session.commit()
    if policy_changed:
        # The rollback expired the unlocked copy; read it again.
        finding = await _finding_in_project(session, project_id, finding_id)
        return await _request_instead(
            session,
            actor,
            project_id,
            finding,
            target=target,
            justification=justification,
            expected_status=expected_status,
            revocation_confirmed=revocation_confirmed,
            cut_over=package_gates([finding.check_type]),
        )
    log.info(
        "security_finding.status.updated" if changed else "security_finding.status.noop",
        finding_id=str(finding_id),
        from_status=previous,
        to_status=target,
        actor_id=str(actor.id),
    )
    session.expire_all()
    return TransitionOutcome(
        detail=await reads.finding_detail(session, project_id, finding_id, actor)
    )


def _assert_state(
    row: SecurityFinding, expected_status: str | None, cut_over: Collection[str]
) -> None:
    """``expected_status`` against the status the transition is checked
    from (:func:`current_status`), and a finding outside the workflow. A
    package finding of a cut-over pair is never outside it: its current
    value is the person's verdict, ``new`` when nobody decided."""
    current = current_status(row, cut_over)
    if expected_status is not None and current != expected_status:
        raise FindingStatusChanged(current)
    if current is None:
        raise FindingOutsideWorkflow()


async def _request_instead(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    finding: SecurityFinding,
    *,
    target: str,
    justification: str | None,
    expected_status: str | None,
    revocation_confirmed: bool,
    cut_over: Collection[str],
) -> TransitionOutcome:
    """The policy gives ``target`` to two people: open the request instead.

    The answers that do not depend on the lock are given here from an
    unlocked read (a finding already at the target is a no-op, not a
    request); the approval service reads the finding again under the lock
    and checks the transition there, and again when somebody approves it.
    """
    from services.finding_approval_service import request_approval

    _assert_state(finding, expected_status, cut_over)
    if current_status(finding, cut_over) == target:
        return TransitionOutcome(
            detail=await reads.finding_detail(session, project_id, finding.id, actor)
        )
    if len((justification or "").strip()) < MIN_JUSTIFICATION_LEN:
        raise JustificationTooThin(
            f"moving a finding to {target!r} needs a second person, and the request "
            f"needs a justification of at least {MIN_JUSTIFICATION_LEN} characters"
        )
    view = await request_approval(
        session,
        actor,
        kind="security_finding",
        subject_id=finding.id,
        target_status=target,
        justification=(justification or "").strip(),
        revocation_confirmed=revocation_confirmed,
    )
    return TransitionOutcome(approval=view)


@dataclass(frozen=True)
class SecretSelector:
    """Every secret finding at one place on one ref (a history scan reports the
    same credential once per commit)."""

    rule_id: str
    location_uri: str
    ref: str


@dataclass(frozen=True)
class BulkRow:
    finding_id: uuid.UUID
    success: bool
    status_code: int
    error: str | None = None
    detail: str | None = None
    allowed_to: list[str] | None = None


async def _secret_selection(
    session: AsyncSession, project_id: uuid.UUID, selector: SecretSelector
) -> list[uuid.UUID]:
    ref = normalize_ref(selector.ref)
    if ref is None:
        raise InvalidRef()
    result, run = SecurityCheckResult, SecurityCheckRun
    on_ref = exists(
        select(literal(1))
        .select_from(result)
        .join(run, and_(run.id == result.run_id, run.project_id == result.project_id))
        .where(result.finding_id == F.id, result.project_id == project_id, run.ref == ref)
        .correlate(F)
    )
    ids = list(
        (
            await session.execute(
                select(F.id)
                .where(
                    F.project_id == project_id,
                    or_(F.check_type == SECRET_CHECK_TYPE, F.secret_category.is_(True)),
                    F.rule_id == selector.rule_id,
                    F.location_uri == selector.location_uri,
                    on_ref,
                )
                .order_by(F.id)
                .limit(BULK_MAX + 1)
            )
        ).scalars()
    )
    if len(ids) > BULK_MAX:
        raise FindingSelectionInvalid(
            f"more than {BULK_MAX} secret findings match; narrow the selection",
            reason="selection_too_large",
        )
    return ids


async def bulk_transition(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    finding_ids: Sequence[uuid.UUID] | None,
    secret: SecretSelector | None,
    target: str,
    justification: str | None,
    revocation_confirmed: bool,
) -> list[BulkRow]:
    """The same transition on many findings of one project.

    The SCA bulk contract: per-row results in request order (ids deduplicated,
    first occurrence kept), one commit for every row that passed, and the
    envelope refused only for what is the same for every row: the project,
    a target the policy gives to two people (409, open requests one finding at
    a time) and a missing justification (422). Per row: not in the project
    (404), the grade (403), a gate whose uploads are the secondary source
    (409, ``secondary_source``), no status (409), already there (200,
    ``already_at_target``), the transition (422) and a secret's revocation
    (422), in that order.
    """
    access = await _authorize(session, actor, project_id)
    _assert_not_archived(access)
    if target in await statuses_requiring_approval(session, project_id):
        raise FindingApprovalRequired(target)
    if target in STATUS_REQUIRES_JUSTIFICATION and (
        len((justification or "").strip()) < MIN_JUSTIFICATION_LEN
    ):
        raise JustificationTooThin(
            f"transition to {target!r} requires a justification of at least "
            f"{MIN_JUSTIFICATION_LEN} characters"
        )

    if secret is not None:
        ids = await _secret_selection(session, project_id, secret)
    else:
        ids = list(dict.fromkeys(finding_ids or ()))
        if not ids or len(ids) > BULK_MAX:
            raise FindingSelectionInvalid(f"name 1 to {BULK_MAX} findings", reason="selection_size")
    if not ids:
        return []

    check_types = list(
        (
            await session.execute(
                select(F.check_type)
                .where(
                    F.id.in_(ids),
                    F.project_id == project_id,
                    # A row only the portal has seen is not in the project
                    # for this write: 404 without waiting for its gate's
                    # judgment lock (and so never 503 while that is busy).
                    ~portal_observation_condition(project_id),
                )
                .distinct()
            )
        ).scalars()
    )
    if not check_types:
        # None of them is in this project: nothing to lock or write.
        return [
            _bulk_outcome(
                None,
                finding_id,
                target=target,
                admin=False,
                justification=justification,
                revocation_confirmed=revocation_confirmed,
            )
            for finding_id in ids
        ]
    results: list[BulkRow] = []
    async with _writing(session):
        access = await _lock(session, actor, access, check_types)
        if target in await statuses_requiring_approval(session, project_id):
            raise FindingApprovalRequired(target)
        rows = await _rows_for_update(session, project_id, ids)
        admin = _is_group_admin(access)
        secondary = await secondary_rows(session, project_id, list(rows))
        cut = package_gates(check_types)
        changing: list[SecurityFinding] = []
        for finding_id in ids:
            row = rows.get(finding_id)
            outcome = _bulk_outcome(
                row,
                finding_id,
                target=target,
                admin=admin,
                justification=justification,
                revocation_confirmed=revocation_confirmed,
                secondary=row is not None and row.id in secondary,
                cut_over=cut,
            )
            results.append(outcome)
            if outcome.success and outcome.error is None and row is not None:
                changing.append(row)
        await write_transitions(
            session,
            project_id=project_id,
            group_id=access.project.group_id,
            rows=changing,
            spec=TransitionSpec(
                target=target,
                justification=justification,
                analyst_id=actor.id,
                confirmed_by=actor.id,
            ),
            now=datetime.now(tz=UTC),
            actor_id=actor.id,
        )
        await session.commit()
    log.info(
        "security_finding.status.bulk_transitioned",
        project_id=str(project_id),
        actor_id=str(actor.id),
        target_status=target,
        attempted=len(ids),
        changed=len(changing),
        by_secret_location=secret is not None,
    )
    return results


def _bulk_outcome(
    row: SecurityFinding | None,
    finding_id: uuid.UUID,
    *,
    target: str,
    admin: bool,
    justification: str | None,
    revocation_confirmed: bool,
    secondary: bool = False,
    cut_over: Collection[str] = (),
) -> BulkRow:
    if row is None:
        return BulkRow(
            finding_id, False, 404, "not_found", "security finding not found in this project"
        )
    if target in STATUS_REQUIRES_TEAM_ADMIN and not admin:
        return BulkRow(
            finding_id,
            False,
            403,
            "forbidden",
            f"transitioning a finding to {target!r} requires role >= group_admin",
        )
    if secondary:
        return BulkRow(
            finding_id,
            False,
            409,
            "secondary_source",
            "this check takes its baseline from the portal's own scan; its uploaded "
            "findings are not changed here",
        )
    current = current_status(row, cut_over)
    if current is None:
        return BulkRow(finding_id, False, 409, "no_status", "no baseline run has seen this finding")
    if current == target:
        return BulkRow(finding_id, True, 200, "already_at_target", f"finding is already {target!r}")
    try:
        assert_transition(
            check_type=row.check_type, current=current, target=target, is_group_admin=admin
        )
        assert_reason(
            target=target,
            justification=justification,
            secret=is_secret(row.check_type, row.secret_category),
            revocation_confirmed=revocation_confirmed,
        )
    except TransitionRefused as exc:
        return BulkRow(
            finding_id,
            False,
            403 if exc.code == "forbidden" else 422,
            exc.code,
            str(exc),
            exc.allowed_to or None,
        )
    return BulkRow(finding_id, True, 200)


# ---------------------------------------------------------------------------
# Assignment and ticket
# ---------------------------------------------------------------------------


_TICKET_CHECK_COLUMNS = (
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
)


async def update_assignment(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    *,
    changes: dict[str, Any],
) -> SecurityFindingDetail:
    """Set who owns a finding and where it is tracked.

    ``changes`` holds only the fields the caller sent: ``null`` clears, an
    absent field is left alone. The assignee must be able to pick the work up
    in the project's group as it is under the lock (an active, non-service
    member, :func:`services.assignee.is_assignable_to_team`). A new
    ``ticket_url`` or ``ticket_key`` clears the last ticket check, which was
    about the old ticket.
    """
    access = await _authorize(session, actor, project_id)
    finding = await _finding_in_project(session, project_id, finding_id)
    check_type = finding.check_type
    unknown = set(changes) - ASSIGNMENT_FIELDS
    if unknown:
        raise FindingAssignmentInvalid(
            f"unsupported assignment fields: {', '.join(sorted(unknown))}",
            reason="unknown_field",
        )
    if not changes:
        raise FindingAssignmentInvalid("no assignment fields supplied", reason="no_fields")
    _assert_not_archived(access)
    if "ticket_url" in changes:
        try:
            changes["ticket_url"] = _validate_ticket_url(changes["ticket_url"])
        except VulnerabilityAssignmentInvalid as exc:
            raise FindingAssignmentInvalid(str(exc), reason="invalid_ticket_url") from exc
    if "ticket_key" in changes and changes["ticket_key"] is not None:
        key = changes["ticket_key"]
        # As for the URL: control characters split log lines and break
        # rendering, and the key is shown and sent to the tracker.
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
            raise FindingAssignmentInvalid(
                "ticket_key must not contain control characters", reason="invalid_ticket_key"
            )
        changes["ticket_key"] = key.strip() or None

    async with _writing(session):
        access = await _lock(session, actor, access, [check_type])
        locked = (await _rows_for_update(session, project_id, [finding_id])).get(finding_id)
        if locked is None:
            raise FindingNotInProject()
        assignee = changes.get("assignee_user_id")
        if assignee is not None and not await is_assignable_to_team(
            session, assignee, access.project.group_id
        ):
            raise FindingAssignmentInvalid(
                "the assignee must be an active person in this project's group",
                reason="assignee_not_assignable",
            )
        changed = {k: v for k, v in changes.items() if getattr(locked, k) != v}
        if changed:
            values = dict(changed)
            if {"ticket_url", "ticket_key"} & set(changed):
                values.update({column: None for column in _TICKET_CHECK_COLUMNS})
            previous = {k: getattr(locked, k) for k in values}
            now = datetime.now(tz=UTC)
            await session.execute(
                update(F)
                .where(F.id == finding_id, F.project_id == project_id)
                # A person's ownership change moves the SCA ``If-Match``
                # token of a cut-over package row (unit 2b-10e); the ticket
                # check below does not.
                .values(**values, updated_at=now, verdict_changed_at=verdict_token_bump(now))
                .execution_options(synchronize_session=False)
            )
            await _insert_audit(
                session,
                [
                    audit_row(
                        actor_id=actor.id,
                        group_id=access.project.group_id,
                        finding_id=finding_id,
                        reason="security_finding_assignment_changed",
                        changed=values,
                        previous=previous,
                        context={
                            "project_id": project_id,
                            "check_type": locked.check_type,
                            "rule_id": locked.rule_id,
                        },
                    )
                ],
            )
        await session.commit()
    log.info(
        "security_finding.assignment.updated",
        finding_id=str(finding_id),
        fields=sorted(changed),
        actor_id=str(actor.id),
    )
    session.expire_all()
    return await reads.finding_detail(session, project_id, finding_id, actor)


async def refresh_ticket(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
) -> TicketStatusRefreshResult:
    """Ask the finding's ticket tracker once and record the answer.

    The outbound call is the SCA one (:func:`services.ticket_status_service.
    check_ticket`: SSRF guard, key from the URL, the organization's credential
    for that host, the adapter's timeouts) and is made without any lock held.
    The answer is then written under the lock, only if the ticket is still the
    one that was asked about (409 ``ticket_changed`` otherwise). A failed
    check is an answer: a previously known status stays.
    """
    access = await _authorize(session, actor, project_id)
    finding = await _finding_in_project(session, project_id, finding_id)
    _assert_not_archived(access)
    ticket_url = (finding.ticket_url or "").strip()
    if not ticket_url:
        raise FindingNoTicket()
    ticket_key = finding.ticket_key
    check_type = finding.check_type
    organization_id = (
        await session.execute(
            select(Team.organization_id).where(Team.id == access.project.group_id)
        )
    ).scalar_one()
    # End the read transaction: nothing is held while the tracker answers.
    await session.commit()

    answer = await check_ticket(
        session,
        organization_id=organization_id,
        ticket_url=ticket_url,
        ticket_key=ticket_key,
        log_id=str(finding_id),
    )
    now = datetime.now(tz=UTC)
    async with _writing(session):
        access = await _lock(session, actor, access, [check_type])
        locked = (await _rows_for_update(session, project_id, [finding_id])).get(finding_id)
        if locked is None:
            raise FindingNotInProject()
        if (locked.ticket_url or "").strip() != ticket_url or locked.ticket_key != ticket_key:
            raise FindingTicketChanged()
        values: dict[str, Any] = {"ticket_checked_at": now, "ticket_check_error": answer.error}
        if answer.error is None:
            values["ticket_status"] = answer.status_name
            values["ticket_resolved"] = answer.resolved
        previous = {k: getattr(locked, k) for k in values}
        await session.execute(
            update(F)
            .where(F.id == finding_id, F.project_id == project_id)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        await _insert_audit(
            session,
            [
                audit_row(
                    actor_id=actor.id,
                    group_id=access.project.group_id,
                    finding_id=finding_id,
                    reason="security_finding_ticket_checked",
                    changed={**values, "ticket_url": ticket_url},
                    previous=previous,
                    context={
                        "project_id": project_id,
                        "check_type": locked.check_type,
                        "rule_id": locked.rule_id,
                    },
                )
            ],
        )
        status_name = values.get("ticket_status", locked.ticket_status)
        resolved = values.get("ticket_resolved", locked.ticket_resolved)
        await session.commit()
    return TicketStatusRefreshResult(
        finding_id=finding_id,
        ticket_status=status_name,
        ticket_resolved=resolved,
        ticket_checked_at=now,
        ticket_check_error=answer.error,
    )


__all__ = [
    "ASSIGNMENT_FIELDS",
    "BULK_MAX",
    "WRITE_MIN_ROLE",
    "BulkRow",
    "SecretSelector",
    "TransitionOutcome",
    "TransitionSpec",
    "audit_row",
    "current_status",
    "package_gates",
    "secondary_gates",
    "secondary_rows",
    "bulk_transition",
    "refresh_ticket",
    "transition_finding",
    "update_assignment",
    "write_transitions",
]
