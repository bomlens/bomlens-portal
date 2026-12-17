# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Holds and scan target retirement over the API (stage 2a, unit 2a-10).

The list of a check's holds, a Team Admin's release or dismissal of a batch
of them, and the direct retirement of scan targets (verdict units). What a
release or a dismissal writes is :mod:`services.security_finding_holds`; what
a retirement writes is :mod:`services.security_check_unit_retirement`. This
module holds the order of the answers and the locks, the same as the finding
writes of unit 2a-09 (:mod:`services.security_finding_write_service`):

``SECURITY_FINDING_STATES_ENABLED`` off (404) before anything is read; the
project not visible (404) or a role below the endpoint's floor (403); an
archived project (409); then, under the ``(project_id, check_type)`` judgment
lock with its bounded wait (503 with ``Retry-After``) and the project row
``FOR SHARE``, the rows named. Per hold, in this order: not in the project's
check (404), the caller may not release it (403: the designator or maker of
the baseline key behind its run, contract 4.5, or the person who asked for
the portal scan behind a portal unit's run, unit 2b-11b; anyone but a super
admin when the designator is no longer known or nothing was pinned on the
portal run), the hold is no longer open (409),
the gate's uploads are the secondary source (409, unit 2a-13's rule), the
policy gives ``fixed`` to two people (409, ask through
``/v1/transition-approvals`` with ``hold_id``), every finding in it has an
open request of its own (409). A retirement names its units all or nothing:
one not in the check (404) or already retired (409) refuses the call.

Releasing and dismissing a hold and retiring a target are a Team Admin's
acts (D2-11). Every change writes explicit audit rows under the caller's id.
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Sequence
from typing import Any, Literal

import structlog
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.authz import is_super_admin
from core.config import security_finding_states_enabled
from core.security import CurrentUser
from models import (
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
)
from models.security_check_vocab import BASELINE_SOURCE_CHECK_TYPES
from models.security_finding_vocab import RESOLVED_STATUS
from schemas.security_finding_hold import (
    HoldUnit,
    RetiredScanTarget,
    ScanTargetRetirementResult,
    SecurityFindingHoldItem,
    SecurityFindingHoldPage,
    SecurityFindingHoldResult,
)
from services import security_finding_holds as holds
from services.gate_policy_service import statuses_requiring_approval
from services.security_check_baseline_source import hold_secondary_condition
from services.security_check_project_access import (
    MANAGE_MIN_ROLE,
    VIEW_MIN_ROLE,
    ProjectAccess,
    authorize_project,
)
from services.security_check_project_errors import (
    RoleInsufficient,
    SecurityFindingsDisabled,
    UnitAlreadyRetired,
    UnitNotInCheck,
)
from services.security_check_unit_retirement import MANUAL, locked_units, retire_units
from services.security_finding_ingest import HOLD_OPEN, AuditBatch
from services.security_finding_read_service import decode_cursor
from services.security_finding_write_service import (
    _assert_not_archived,
    _is_group_admin,
    _lock,
    _writing,
)

log = structlog.get_logger("services.security_finding_hold")

LIST_LIMIT_DEFAULT = 50
LIST_LIMIT_MAX = 200

#: Lowest role that releases or dismisses a hold or retires a target.
DECIDE_MIN_ROLE = MANAGE_MIN_ROLE

_CURSOR_KIND = "hold"

HoldAction = Literal["release", "dismiss"]


async def _authorize(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, minimum_role: str
) -> ProjectAccess:
    if not security_finding_states_enabled():
        raise SecurityFindingsDisabled()
    return await authorize_project(session, actor, project_id, minimum_role=minimum_role)


def _audit(group_id: uuid.UUID, actor: CurrentUser) -> AuditBatch:
    return AuditBatch.for_request(group_id, actor.id)


async def _lock_as_admin(
    session: AsyncSession, actor: CurrentUser, access: ProjectAccess, check_type: str
) -> ProjectAccess:
    """The judgment lock and the project row; a project that moved while the
    request waited is authorized again, as a Team Admin."""
    access = await _lock(session, actor, access, [check_type])
    if not _is_group_admin(access):
        raise RoleInsufficient(DECIDE_MIN_ROLE)
    return access


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


def _encode_cursor(row: SecurityFindingHold) -> str:
    raw = json.dumps([_CURSOR_KIND, row.created_at.isoformat(), str(row.id)]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


async def list_holds(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    check_type: str,
    *,
    statuses: Sequence[str],
    limit: int,
    cursor: str | None,
) -> SecurityFindingHoldPage:
    """The check's holds, newest first; ``statuses`` empty means every status."""
    await _authorize(session, actor, project_id, VIEW_MIN_ROLE)
    hold, unit, run, target = (
        SecurityFindingHold,
        SecurityCheckUnit,
        SecurityCheckRun,
        SecurityFindingTarget,
    )
    held_count = (
        select(func.count(target.id))
        .where(target.hold_id == hold.id, target.state == "held")
        .correlate(hold)
        .scalar_subquery()
    )
    pending = (
        select(TransitionApproval.id)
        .where(TransitionApproval.hold_id == hold.id, TransitionApproval.state == "pending")
        .correlate(hold)
        .limit(1)
        .scalar_subquery()
    )
    # The same reading as the release (holds.key_holders), portal runs too.
    designator_known = holds.designator_known_condition(run)
    statement = (
        select(
            hold,
            unit.tool_family,
            unit.scan_target,
            unit.retired_at,
            run.received_at,
            held_count,
            pending,
            designator_known,
        )
        .join(unit, unit.id == hold.unit_id)
        .join(run, run.id == hold.run_id)
        .where(hold.project_id == project_id, hold.check_type == check_type)
        .order_by(hold.created_at.desc(), hold.id.desc())
        .limit(limit + 1)
    )
    if statuses:
        statement = statement.where(hold.status.in_(list(statuses)))
    if cursor is not None:
        moment, last_id = decode_cursor(_CURSOR_KIND, cursor)
        statement = statement.where(
            or_(hold.created_at < moment, and_(hold.created_at == moment, hold.id < last_id))
        )
    rows = (await session.execute(statement)).all()
    page = rows[:limit]
    items = [
        SecurityFindingHoldItem(
            id=row.id,
            check_type=row.check_type,
            unit=HoldUnit(
                unit_id=row.unit_id,
                tool_family=tool_family,
                scan_target=scan_target,
                retired_at=retired_at,
            ),
            run_id=row.run_id,
            run_received_at=received_at,
            reason=row.reason,
            status=row.status,
            finding_count=row.finding_count,
            held_count=count,
            pending_approval_id=pending_id,
            designator_known=bool(known),
            decided_by_user_id=row.decided_by_user_id,
            decided_at=row.decided_at,
            created_at=row.created_at,
        )
        for row, tool_family, scan_target, retired_at, received_at, count, pending_id, known in page
    ]
    return SecurityFindingHoldPage(
        items=items,
        next_cursor=_encode_cursor(page[-1][0]) if len(rows) > limit else None,
    )


# ---------------------------------------------------------------------------
# Release and dismissal
# ---------------------------------------------------------------------------


def _refused(
    hold_id: uuid.UUID, code: int, error: str, detail: str, **extra: Any
) -> SecurityFindingHoldResult:
    return SecurityFindingHoldResult(
        hold_id=hold_id, success=False, status_code=code, error=error, detail=detail, **extra
    )


_REFUSAL_DETAIL = {
    holds.REFUSAL_KEY_HOLDER: (
        "the person who designated or made the baseline key behind this hold, or who "
        "asked for the portal scan behind it, cannot release it"
    ),
    holds.REFUSAL_TARGET_RETIRER: (
        "you retired the scan target behind this hold; somebody else releases it"
    ),
    holds.REFUSAL_DESIGNATOR_UNKNOWN: (
        "the baseline key designation behind this hold no longer names who designated it; "
        "only a super admin who did not make the key may release it"
    ),
}


async def decide_holds(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    check_type: str,
    *,
    action: HoldAction,
    hold_ids: Sequence[uuid.UUID],
    justification: str,
) -> list[SecurityFindingHoldResult]:
    """Release or dismiss holds of one check. Per-hold results in request
    order (ids deduplicated, first occurrence kept), one commit for all."""
    access = await _authorize(session, actor, project_id, DECIDE_MIN_ROLE)
    _assert_not_archived(access)
    ids = list(dict.fromkeys(hold_ids))
    reason = justification.strip()
    async with _writing(session):
        access = await _lock_as_admin(session, actor, access, check_type)
        # Identity after the access check (the project's role already reached).
        super_admin = is_super_admin(actor)
        needs_two = action == "release" and RESOLVED_STATUS in await statuses_requiring_approval(
            session, project_id
        )
        audit = _audit(access.project.group_id, actor)

        def work(sync: Session) -> list[SecurityFindingHoldResult]:
            found = {
                row.id: row
                for row in sync.execute(
                    select(SecurityFindingHold)
                    .where(
                        SecurityFindingHold.id.in_(ids),
                        SecurityFindingHold.project_id == project_id,
                        SecurityFindingHold.check_type == check_type,
                    )
                    .order_by(SecurityFindingHold.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).scalars()
            }
            holders = holds.key_holders(sync, list(found)) if action == "release" else {}
            # Unit 2b-11: by the hold's unit, not the gate. A portal unit's
            # hold on a pair the portal judges is released like any other.
            secondary = (
                secondary_holds(sync, project_id, check_type, list(found))
                if action == "release"
                else set()
            )
            out = [
                _decide_one(
                    sync,
                    found.get(hold_id),
                    hold_id,
                    action=action,
                    holders=holders.get(hold_id),
                    actor_id=actor.id,
                    super_admin=super_admin,
                    needs_two=needs_two,
                    secondary=hold_id in secondary,
                    justification=reason,
                    audit=audit,
                )
                for hold_id in ids
            ]
            audit.flush(sync)
            return out

        results = await session.run_sync(work)
        await session.commit()
    log.info(
        f"security_finding.hold.{action}",
        project_id=str(project_id),
        check_type=check_type,
        actor_id=str(actor.id),
        attempted=len(ids),
        succeeded=sum(1 for r in results if r.success),
    )
    return results


def secondary_holds(
    sync: Session, project_id: uuid.UUID, check_type: str, hold_ids: Sequence[uuid.UUID]
) -> set[uuid.UUID]:
    """The holds among ``hold_ids`` that belong to the secondary source
    (:func:`services.security_check_baseline_source.hold_secondary_condition`).
    One statement. Read under the judgment lock: a change of the source or a
    cutover takes it too."""
    if not hold_ids or check_type not in BASELINE_SOURCE_CHECK_TYPES:
        return set()
    hold, unit = SecurityFindingHold, SecurityCheckUnit
    return set(
        sync.execute(
            select(hold.id)
            .join(unit, unit.id == hold.unit_id)
            .where(
                hold.id.in_(list(hold_ids)),
                hold.project_id == project_id,
                hold.check_type == check_type,
                hold_secondary_condition(project_id, check_type, unit.tool_family),
            )
        ).scalars()
    )


def _decide_one(
    sync: Session,
    hold: SecurityFindingHold | None,
    hold_id: uuid.UUID,
    *,
    action: HoldAction,
    holders: holds.KeyHolders | None,
    actor_id: uuid.UUID,
    super_admin: bool,
    needs_two: bool,
    secondary: bool,
    justification: str,
    audit: AuditBatch,
) -> SecurityFindingHoldResult:
    if hold is None:
        return _refused(hold_id, 404, "not_found", "hold not found in this project's check")
    if action == "release":
        # Who before what state the hold is in (hardening rule 1).
        refusal = (
            holds.release_refusal(holders, actor_id, super_admin=super_admin)
            if holders is not None
            else holds.REFUSAL_DESIGNATOR_UNKNOWN
        )
        if refusal is not None:
            return _refused(hold_id, 403, refusal, _REFUSAL_DETAIL[refusal])
    if hold.status != HOLD_OPEN:
        return _refused(
            hold_id,
            409,
            "hold_closed",
            f"this hold is already {hold.status}",
            hold_status=hold.status,
        )
    if action == "dismiss":
        returned = holds.dismiss_hold(
            sync, hold_id, actor_id=actor_id, justification=justification, audit=audit
        )
        return SecurityFindingHoldResult(
            hold_id=hold_id,
            success=True,
            status_code=200,
            hold_status="dismissed",
            returned_count=returned,
        )
    if secondary:
        return _refused(
            hold_id,
            409,
            "secondary_source",
            "this hold belongs to the secondary source of its check (the uploads while "
            "the portal's own scan is the baseline); it is not released here",
            hold_status=HOLD_OPEN,
        )
    if needs_two:
        return _refused(
            hold_id,
            409,
            "approval_required",
            "the policy gives `fixed` to two people: ask for the release through "
            "/v1/transition-approvals with this hold_id",
            hold_status=HOLD_OPEN,
        )
    outcome = holds.release_hold(
        sync, hold_id, actor_id=actor_id, justification=justification, audit=audit
    )
    if outcome.released == 0 and outcome.skipped:
        return _refused(
            hold_id,
            409,
            "findings_have_open_requests",
            "every finding in this hold has its own open request; decide those first",
            hold_status=HOLD_OPEN,
            skipped_finding_ids=outcome.skipped,
        )
    return SecurityFindingHoldResult(
        hold_id=hold_id,
        success=True,
        status_code=200,
        hold_status=outcome.hold_status,  # type: ignore[arg-type]
        released_count=outcome.released,
        resolved_count=outcome.resolved,
        skipped_finding_ids=outcome.skipped,
    )


# ---------------------------------------------------------------------------
# Retirement
# ---------------------------------------------------------------------------


async def retire_targets(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    check_type: str,
    *,
    unit_ids: Sequence[uuid.UUID],
    reason: str,
) -> ScanTargetRetirementResult:
    """Retire scan targets of one check now (``retired_kind = 'manual'``).

    What only they show is held for a Team Admin (``unit_retired``), as the
    daily sweep does; nothing is resolved. A new baseline run of a target
    brings it back.
    """
    access = await _authorize(session, actor, project_id, DECIDE_MIN_ROLE)
    _assert_not_archived(access)
    ids = list(dict.fromkeys(unit_ids))
    note = reason.strip()
    async with _writing(session):
        access = await _lock_as_admin(session, actor, access, check_type)
        audit = _audit(access.project.group_id, actor)

        def work(sync: Session) -> ScanTargetRetirementResult:
            units = locked_units(sync, project_id, check_type)
            by_id = {row.id: row for row in units}
            if any(unit_id not in by_id for unit_id in ids):
                raise UnitNotInCheck()
            if any(by_id[unit_id].retired_at is not None for unit_id in ids):
                raise UnitAlreadyRetired()
            now = sync.execute(select(func.now())).scalar_one()
            result = retire_units(
                sync,
                project_id,
                check_type,
                units,
                set(ids),
                kind=MANUAL,
                now=now,
                audit=audit,
                reason=note,
                actor_id=actor.id,
            )
            audit.flush(sync)
            return ScanTargetRetirementResult(
                units=[
                    RetiredScanTarget(
                        unit_id=unit_id,
                        tool_family=by_id[unit_id].tool_family,
                        scan_target=by_id[unit_id].scan_target,
                        retired_at=now,
                    )
                    for unit_id in ids
                ],
                findings_held=result.findings_held,
            )

        outcome = await session.run_sync(work)
        await session.commit()
    log.info(
        "security_check.unit.retired",
        project_id=str(project_id),
        check_type=check_type,
        actor_id=str(actor.id),
        units=len(ids),
        findings_held=outcome.findings_held,
    )
    return outcome


__all__ = [
    "DECIDE_MIN_ROLE",
    "LIST_LIMIT_DEFAULT",
    "LIST_LIMIT_MAX",
    "decide_holds",
    "list_holds",
    "retire_targets",
]
