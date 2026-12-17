# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Closing a hold: a person's release or dismissal, and the holds nothing is
left in (stage 2a, unit 2a-10). Sync SQLAlchemy.

The API runs these on its async session through ``run_sync`` and the two-person
approval applies a release the same way; retention runs
:func:`close_empty_holds` in its own transaction. Every caller holds the
``(project_id, check_type)`` judgment lock first.

Release. The held resolutions are recorded as the run that opened the hold
would have recorded them (:func:`services.security_finding_judgment.
judge_hold_release`): at that run's ``received_at`` (a retired scan target's
hold: at the decision, :func:`_resolution_time`), under the hold reason's
resolution context, only for findings no other active unit still shows. The
targets leave the hold as ``absent`` in its unit. A finding with its own open
status request stays in the hold (plan revision 1, R7: one open request per
finding, and resolving it would answer that request's question for it); the
hold then stays open with what is left, and closes once a later release
empties it. Contract 4.5 names who may not release: the designator of the
baseline key behind the run and the person who made the key
(:func:`release_refusal`). A portal run (``self_scan``) has no designation;
the person who asked for its scan, pinned on the run, takes the designator's
place, and a scan the server started on its own excludes nobody (unit
2b-11b, :func:`key_holders`).

Dismissal. The findings stay open: the held targets go back to ``present`` in
their unit, so the next current run of the unit judges them again. Dismissing
a retirement hold leaves present targets in a retired unit; the retirement
sweep does not hold them again on the same evidence (see
:mod:`services.security_check_unit_retirement`).

A hold that closes, by any path, closes the release requests still waiting on
it (:func:`services.security_finding_ingest.reject_pending_hold_approvals`).
Every change writes an explicit audit row: the hold, each finding
transition, each closed request.

Secondary source (unit 2a-13): the callers refuse to release a hold of a
gate whose uploads are the secondary source, before calling
:func:`release_hold` (the hold API per hold, the approval on request and
approval). Dismissing one resolves nothing and stays allowed.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import case, exists, func, literal, select, update
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from models import (
    ProjectSecurityCheckBaselineKey,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFindingHold,
    SecurityFindingTarget,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import HOLD_REASON_RESOLUTION_CONTEXT
from services import security_finding_judgment as judgment
from services.security_check_baseline_source import is_hold_secondary, unit_judges_condition
from services.security_check_self_scan import SELF_SCAN, STARTER_SYSTEM, STARTER_USER
from services.security_finding_ingest import (
    HOLD_DISMISSED,
    HOLD_EMPTIED_NOTE,
    HOLD_OPEN,
    HOLD_RELEASED,
    AuditBatch,
    _finding_rows,
    reject_pending_hold_approvals,
    unit_diff,
    write_finding_transitions,
)

#: ``decision_note`` of a release request closed because a person released or
#: dismissed the hold directly.
HOLD_DECIDED_NOTE = "closed without a decision: the hold was released or dismissed directly"

#: Refusal tokens of :func:`release_refusal`.
REFUSAL_KEY_HOLDER = "baseline_key_holder"
REFUSAL_DESIGNATOR_UNKNOWN = "designator_unknown"
REFUSAL_TARGET_RETIRER = "target_retirer"


# ---------------------------------------------------------------------------
# Who may release
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyHolders:
    """Who stands behind the baseline run of a hold (contract 4.5).

    For a portal run (``self_scan``, unit 2b-11b) the pinned starter of its
    scan stands in for the designation: a person's scan names that person as
    the designator, a scan the server started names nobody and is known all
    the same, and a run with nothing pinned is not found."""

    #: The run's baseline key designation still exists (a portal run: who
    #: started its scan is pinned).
    designation_found: bool
    designator_id: uuid.UUID | None
    #: NULL when the key's maker is not known (a key made before 0096), and
    #: always for a portal run, which has no key.
    minter_id: uuid.UUID | None
    #: For a retired scan target's hold: the person who retired the target
    #: by hand (``retired_kind = 'manual'``), while it stays retired.
    retirer_id: uuid.UUID | None = None
    #: A portal run whose scan the server started (a webhook): no
    #: person stands behind it, so nobody is excluded as its designator.
    started_by_system: bool = False

    @property
    def designator_known(self) -> bool:
        return self.designation_found and (self.designator_id is not None or self.started_by_system)


def designator_known_condition(run: Any = SecurityCheckRun) -> ColumnElement[bool]:
    """SQL twin of :attr:`KeyHolders.designator_known` for a hold's run, for
    the hold list. A portal run: who started its scan is pinned. Any other:
    its designation still exists and still names its designator."""
    key = ProjectSecurityCheckBaselineKey
    designated = exists(
        select(literal(1)).where(
            key.id == run.baseline_designation_id, key.designated_by_user_id.is_not(None)
        )
    ).correlate(run)
    return func.coalesce(
        case(
            (run.source == SELF_SCAN, run.scan_starter.in_((STARTER_USER, STARTER_SYSTEM))),
            else_=designated,
        ),
        literal(False),
    )


def key_holders(session: Session, hold_ids: list[uuid.UUID]) -> dict[uuid.UUID, KeyHolders]:
    """The designation behind each hold's run, by hold id.

    The one reading of who stands behind a hold: the direct release and the
    two-person decision both call it. A portal run reads only what is pinned
    on the run row, never ``scans`` (unit 2b-11b): the scan row goes with
    retention and its requester with the account."""
    if not hold_ids:
        return {}
    key = ProjectSecurityCheckBaselineKey
    hold, unit, run = SecurityFindingHold, SecurityCheckUnit, SecurityCheckRun
    rows = session.execute(
        select(
            hold.id,
            key.id,
            key.designated_by_user_id,
            key.key_minted_by_user_id,
            hold.reason,
            unit.retired_kind,
            unit.retired_by_user_id,
            run.source,
            run.scan_starter,
            run.scan_requester_id,
        )
        .join(run, run.id == hold.run_id)
        .join(unit, unit.id == hold.unit_id)
        .outerjoin(key, key.id == run.baseline_designation_id)
        .where(hold.id.in_(hold_ids))
    ).all()
    out: dict[uuid.UUID, KeyHolders] = {}
    for row in rows:
        retirer = (
            row.retired_by_user_id
            if row.reason == judgment.HOLD_UNIT_RETIRED and row.retired_kind == "manual"
            else None
        )
        if row.source == SELF_SCAN:
            out[row[0]] = KeyHolders(
                designation_found=row.scan_starter in (STARTER_USER, STARTER_SYSTEM),
                designator_id=row.scan_requester_id if row.scan_starter == STARTER_USER else None,
                minter_id=None,
                retirer_id=retirer,
                started_by_system=row.scan_starter == STARTER_SYSTEM,
            )
            continue
        out[row[0]] = KeyHolders(
            designation_found=row[1] is not None,
            designator_id=row.designated_by_user_id,
            minter_id=row.key_minted_by_user_id,
            retirer_id=retirer,
        )
    return out


def release_refusal(holders: KeyHolders, actor_id: uuid.UUID, *, super_admin: bool) -> str | None:
    """Why ``actor_id`` may not release (or agree to release) this hold, or None.

    Contract 4.5: neither the designator of the run's baseline key nor the
    person who made the key. When the designator cannot be named (the
    designation went with its key, or the designator's account was deleted)
    nobody can be shown not to be that person, so only a super admin may
    release, and still not the key's maker when that is known (unit 2a-10;
    the plan's proposal, decision recorded in the PR). A key whose maker is
    unknown excludes the designator only, as contract 4.5 allows.

    A portal run (unit 2b-11b): the person who asked for its scan is the
    designator, a super admin included; a scan the server started excludes
    nobody; a run with nothing pinned (recorded before 0113) is a super
    admin's, as an unknown designator is.

    Separation of duties for a retired scan target: the person who retired
    it by hand does not also release the hold the retirement opened, or one
    person could retire a target and resolve what only it still showed.
    """
    if not holders.designator_known:
        if not super_admin or actor_id == holders.minter_id:
            return REFUSAL_DESIGNATOR_UNKNOWN
    elif actor_id in (holders.designator_id, holders.minter_id):
        return REFUSAL_KEY_HOLDER
    if holders.retirer_id is not None and actor_id == holders.retirer_id:
        return REFUSAL_TARGET_RETIRER
    return None


# ---------------------------------------------------------------------------
# Shared steps
# ---------------------------------------------------------------------------


def open_approval_finding_ids(session: Session, finding_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    """Which of these findings have a pending status request of their own (R7).

    A request of the old kind counts too: one waiting on a scan row
    (``finding_id``) linked to the finding, which a package finding of a pair
    not cut over yet can have (the cutover moves them to the finding, unit
    2b-10b, so a cut-over pair has none left).

    Read under the judgment lock; a request takes it too, so none appears
    between this read and the release.
    """
    if not finding_ids:
        return set()
    approval = TransitionApproval
    snapshot = VulnerabilityFinding
    on_finding = select(approval.security_finding_id.label("finding_id")).where(
        approval.state == "pending",
        approval.security_finding_id.in_(finding_ids),
    )
    on_scan_row = (
        select(snapshot.security_finding_id.label("finding_id"))
        .join(approval, approval.finding_id == snapshot.id)
        .where(approval.state == "pending", snapshot.security_finding_id.in_(finding_ids))
    )
    rows = session.execute(on_finding.union(on_scan_row))
    return {value for (value,) in rows if value is not None}


def _locked_hold(session: Session, hold_id: uuid.UUID) -> SecurityFindingHold:
    hold = session.execute(
        select(SecurityFindingHold)
        .where(SecurityFindingHold.id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()
    if hold.status != HOLD_OPEN:
        raise HoldNotOpen(hold.status)
    return hold


def _held_targets(session: Session, hold: SecurityFindingHold) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """``(target id, finding id)`` of what the hold still holds, locked."""
    target = SecurityFindingTarget
    return [
        (target_id, finding_id)
        for target_id, finding_id in session.execute(
            select(target.id, target.finding_id)
            .where(
                target.hold_id == hold.id,
                target.unit_id == hold.unit_id,
                target.state == judgment.STATE_HELD,
            )
            .order_by(target.finding_id)
            .with_for_update()
        )
    ]


def _move_targets(
    session: Session, target_ids: list[uuid.UUID], hold_id: uuid.UUID, state: str
) -> None:
    if not target_ids:
        return
    target = SecurityFindingTarget
    moved = session.execute(
        update(target)
        .where(
            target.id.in_(target_ids),
            target.hold_id == hold_id,
            target.state == judgment.STATE_HELD,
        )
        .values(state=state, hold_id=None, hold_reason=None, changed_at=func.now()),
        execution_options={"synchronize_session": False},
    ).rowcount
    if moved != len(target_ids):
        raise RuntimeError(f"hold targets changed under the lock ({moved} of {len(target_ids)})")


def _unit(session: Session, unit_id: uuid.UUID) -> SecurityCheckUnit:
    unit = session.get(SecurityCheckUnit, unit_id)
    assert unit is not None  # RESTRICT FK from the hold
    return unit


def _close(
    session: Session,
    hold: SecurityFindingHold,
    status: str,
    *,
    decided_by: uuid.UUID | None,
    audit: AuditBatch,
    reason: str,
    note: str,
    extra: dict[str, Any] | None = None,
) -> None:
    closed = session.execute(
        update(SecurityFindingHold)
        .where(SecurityFindingHold.id == hold.id, SecurityFindingHold.status == HOLD_OPEN)
        .values(
            status=status,
            decided_by_user_id=decided_by,
            decided_at=func.now(),
            updated_at=func.now(),
        ),
        execution_options={"synchronize_session": False},
    ).rowcount
    if closed != 1:
        raise RuntimeError(f"hold {hold.id} changed under the lock")
    audit.add(
        "update",
        "security_finding_holds",
        hold.id,
        {
            "reason": reason,
            **unit_diff(_unit(session, hold.unit_id)),
            "hold_reason": hold.reason,
            "run_id": hold.run_id,
            "previous_status": HOLD_OPEN,
            "status": status,
            **(extra or {}),
        },
    )
    reject_pending_hold_approvals(session, [hold.id], note=note, audit=audit)


class HoldNotOpen(Exception):
    """The hold was released or dismissed already."""

    def __init__(self, status: str) -> None:
        super().__init__(f"this hold is already {status}")
        self.status = status


# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------


@dataclass
class ReleaseResult:
    #: Targets that left the hold.
    released: int = 0
    #: Findings that resolved (the others are still shown by another active
    #: unit, or were already resolved).
    resolved: int = 0
    #: Findings left in the hold for their own open request (R7).
    skipped: list[uuid.UUID] = field(default_factory=list)
    #: The hold's status afterwards.
    hold_status: str = HOLD_OPEN


def release_hold(
    session: Session,
    hold_id: uuid.UUID,
    *,
    actor_id: uuid.UUID,
    justification: str,
    audit: AuditBatch,
    approval_id: uuid.UUID | None = None,
) -> ReleaseResult:
    """Record the hold's resolutions. The caller holds the judgment lock and
    has checked who may release; raises :class:`HoldNotOpen`.

    When every held finding has an open request of its own nothing is
    written and the result has ``released == 0`` and ``skipped`` set; the
    caller answers that as a refusal.
    """
    hold = _locked_hold(session, hold_id)
    held = _held_targets(session, hold)
    skipped = open_approval_finding_ids(session, [finding_id for _, finding_id in held])
    releasing = [(t, f) for t, f in held if f not in skipped]
    result = ReleaseResult(skipped=sorted(skipped))
    if held and not releasing:
        return result
    context = {
        "project_id": hold.project_id,
        "hold_id": hold.id,
        "hold_reason": hold.reason,
        "run_id": hold.run_id,
        "unit_id": hold.unit_id,
        "approval_id": approval_id,
        "justification": justification,
    }
    if releasing:
        finding_ids = [finding_id for _, finding_id in releasing]
        _move_targets(session, [t for t, _ in releasing], hold.id, judgment.STATE_ABSENT)
        resolved_at = _resolution_time(session, hold)
        findings = _finding_rows(
            session,
            hold.project_id,
            hold.check_type,
            finding_ids,
            # Unit 2b-11: by the hold's unit. A portal unit's hold on a pair
            # the portal judges resolves the portal's rows.
            secondary=is_hold_secondary(session, hold.project_id, hold.check_type, hold.unit_id),
        )
        transitions = judgment.judge_hold_release(
            finding_ids=finding_ids,
            resolved_at=resolved_at,
            context=HOLD_REASON_RESOLUTION_CONTEXT[hold.reason],
            findings=findings,
            blocked=_shown_elsewhere(session, hold, finding_ids),
        )
        result.resolved = write_finding_transitions(
            session,
            hold.project_id,
            hold.check_type,
            transitions,
            findings,
            audit,
            reason="security_finding_hold_released",
            context=lambda _item: context,
        )
        result.released = len(releasing)
    counts = {
        "released_count": result.released,
        "resolved_count": result.resolved,
        "skipped_finding_ids": result.skipped,
        "approval_id": approval_id,
        "justification": justification,
    }
    if skipped:
        # R7: the hold stays open with what is left.
        audit.add(
            "update",
            "security_finding_holds",
            hold.id,
            {
                "reason": "security_finding_hold_partly_released",
                **unit_diff(_unit(session, hold.unit_id)),
                "hold_reason": hold.reason,
                "run_id": hold.run_id,
                "status": HOLD_OPEN,
                **counts,
            },
        )
        return result
    # Nothing left to hold: released when something resolved through it, as
    # the ingest closes an emptied hold.
    result.hold_status = HOLD_RELEASED if releasing else HOLD_DISMISSED
    _close(
        session,
        hold,
        result.hold_status,
        decided_by=actor_id,
        audit=audit,
        reason="security_finding_hold_released",
        note=HOLD_DECIDED_NOTE,
        extra=counts,
    )
    return result


def _resolution_time(session: Session, hold: SecurityFindingHold) -> datetime:
    """When a released hold's findings resolve.

    The run's receipt for a hold on what a run reported (a drop, a tool
    version change, a rule list, the first calculation): the resolution
    belongs to the run's place in the order (R3). A retired scan target's hold
    has no run that saw the findings go: its run is the last one that still
    showed them, so its time would backdate the resolution. It resolves when
    the person decides, by the database's clock, and the context
    (``unit_retired_hold``) keeps it out of mean time to remediate.
    """
    if hold.reason == judgment.HOLD_UNIT_RETIRED:
        now: datetime = session.execute(select(func.now())).scalar_one()
        return now
    received: datetime = session.execute(
        select(SecurityCheckRun.received_at).where(SecurityCheckRun.id == hold.run_id)
    ).scalar_one()
    return received


def _shown_elsewhere(
    session: Session, hold: SecurityFindingHold, finding_ids: list[uuid.UUID]
) -> frozenset[uuid.UUID]:
    """Findings another active unit of the pair still shows or holds.

    Only units of the path that judges the pair count (D2b-22, unit 2b-11):
    on a pair the portal's own scan judges, an upload's unit is the secondary
    source's and keeps nothing open; elsewhere a portal unit is not counted,
    as the upload's own judgment does not count it."""
    target, unit = SecurityFindingTarget, SecurityCheckUnit
    return frozenset(
        session.execute(
            select(target.finding_id)
            .join(unit, unit.id == target.unit_id)
            .where(
                target.finding_id.in_(finding_ids),
                unit.project_id == hold.project_id,
                unit.check_type == hold.check_type,
                unit.id != hold.unit_id,
                unit.retired_at.is_(None),
                unit_judges_condition(hold.project_id, hold.check_type, unit.tool_family),
                target.state.in_((judgment.STATE_PRESENT, judgment.STATE_HELD)),
            )
            .distinct()
        ).scalars()
    )


# ---------------------------------------------------------------------------
# Dismissal
# ---------------------------------------------------------------------------


def dismiss_hold(
    session: Session,
    hold_id: uuid.UUID,
    *,
    actor_id: uuid.UUID,
    justification: str,
    audit: AuditBatch,
) -> int:
    """Keep the findings open: the held targets go back to ``present`` and the
    hold is ``dismissed``. Returns how many targets went back. Raises
    :class:`HoldNotOpen`."""
    hold = _locked_hold(session, hold_id)
    held = _held_targets(session, hold)
    _move_targets(session, [t for t, _ in held], hold.id, judgment.STATE_PRESENT)
    _close(
        session,
        hold,
        HOLD_DISMISSED,
        decided_by=actor_id,
        audit=audit,
        reason="security_finding_hold_dismissed",
        note=HOLD_DECIDED_NOTE,
        extra={"returned_count": len(held), "justification": justification},
    )
    return len(held)


# ---------------------------------------------------------------------------
# Holds with nothing left in them
# ---------------------------------------------------------------------------


def close_empty_holds(
    session: Session, project_id: uuid.UUID, check_type: str, audit: AuditBatch
) -> int:
    """Dismiss the pair's open holds that hold no target any more.

    The ingest closes a hold its own run empties. A hold can also lose its
    targets with its findings (a finding removed by retention takes its
    target rows with it); nothing resolved through it, so it is
    ``dismissed``, by nobody. Its waiting release requests close with it.
    """
    hold = SecurityFindingHold
    target = SecurityFindingTarget
    still_held = exists().where(target.hold_id == hold.id, target.state == judgment.STATE_HELD)
    empty = list(
        session.execute(
            select(hold)
            .where(
                hold.project_id == project_id,
                hold.check_type == check_type,
                hold.status == HOLD_OPEN,
                ~still_held,
            )
            .order_by(hold.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalars()
    )
    for row in empty:
        _close(
            session,
            row,
            HOLD_DISMISSED,
            decided_by=None,
            audit=audit,
            reason="security_finding_hold_emptied",
            note=HOLD_EMPTIED_NOTE,
            extra={"cause": "no_held_targets"},
        )
    return len(empty)


__all__ = [
    "HOLD_DECIDED_NOTE",
    "REFUSAL_DESIGNATOR_UNKNOWN",
    "REFUSAL_KEY_HOLDER",
    "REFUSAL_TARGET_RETIRER",
    "HoldNotOpen",
    "KeyHolders",
    "designator_known_condition",
    "ReleaseResult",
    "close_empty_holds",
    "dismiss_hold",
    "key_holders",
    "open_approval_finding_ids",
    "release_hold",
    "release_refusal",
]
