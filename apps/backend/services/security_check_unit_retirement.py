# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retirement of verdict units (stage 2a: R2 automatic, 2a-10 by a Group
Admin). Sync SQLAlchemy.

A unit that has had no baseline run for ``SECURITY_CHECK_TARGET_RETIRE_DAYS``
is retired: the unit row records it (``retired_kind = 'auto'``), and the
findings only that unit still shows are held for a person
(``held(unit_retired)``) instead of being resolved. Retention follows the
stored retirement. A later baseline run brings the unit back (the ingest
path). Nothing here records a resolution. A Team Admin retires a unit
directly through ``POST .../security-checks/{check_type}/targets/retire``,
which calls :func:`retire_units` with ``kind = 'manual'`` and a reason.

One transaction per ``(project_id, check_type)``, holding the judgment lock.
Each retirement and each hold gets its own audit row, with ``scan_target``
redacted. Runs only while ``SECURITY_FINDING_STATES_ENABLED`` is on.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.config import security_check_target_retire_days
from models import (
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
)
from services import security_finding_judgment as judgment
from services.security_check_baseline_source import PORTAL_TOOL_FAMILY
from services.security_check_ingest_service import acquire_judgment_lock
from services.security_finding_ingest import (
    HOLD_OPEN,
    AuditBatch,
    team_of,
    unit_diff,
    write_holds,
    write_targets,
)

log = structlog.get_logger("security_check.unit_retirement")

AUTO = "auto"
MANUAL = "manual"


@dataclass
class RetirementResult:
    units_retired: int = 0
    findings_held: int = 0

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def pairs_with_due_units(session: Session, now: datetime) -> list[tuple[uuid.UUID, str]]:
    """``(project_id, check_type)`` with an active unit past the window."""
    unit = SecurityCheckUnit
    cutoff = now - timedelta(days=security_check_target_retire_days())
    rows = session.execute(
        select(unit.project_id, unit.check_type)
        .where(unit.retired_at.is_(None), unit.last_baseline_received_at < cutoff)
        .distinct()
        .order_by(unit.project_id, unit.check_type)
    ).all()
    return [(project_id, check_type) for project_id, check_type in rows]


def _targets(session: Session, project_id: uuid.UUID, check_type: str) -> list[Any]:
    """Target rows of the pair's non-secret findings (secrets have no holds)."""
    target = SecurityFindingTarget
    finding = SecurityFinding
    rows = session.execute(
        select(target.finding_id, target.unit_id, target.state, target.hold_reason)
        .join(finding, finding.id == target.finding_id)
        .where(
            target.project_id == project_id,
            target.check_type == check_type,
            # Every result of the secret gate has it too (the normalizer).
            finding.secret_category.is_(False),
        )
    )
    return [
        judgment.TargetState(finding_id=f, unit_id=u, state=s, hold_reason=r) for f, u, s, r in rows
    ]


def retire_due_units(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> RetirementResult:
    """Retire the pair's units past the window. The caller commits."""
    acquire_judgment_lock(session, project_id, check_type)
    units = locked_units(session, project_id, check_type)
    due = set(
        judgment.units_due_for_retirement(
            [
                judgment.UnitActivity(
                    id=row.id,
                    last_baseline_received_at=row.last_baseline_received_at,
                    retired=row.retired_at is not None,
                )
                for row in units
            ],
            now=now,
            retire_days=security_check_target_retire_days(),
        )
    )
    if not due:
        return RetirementResult()
    audit = AuditBatch(team_of(session, project_id))
    result = retire_units(
        session,
        project_id,
        check_type,
        units,
        due,
        kind=AUTO,
        now=now,
        audit=audit,
    )
    audit.flush(session)
    return result


def locked_units(
    session: Session, project_id: uuid.UUID, check_type: str
) -> list[SecurityCheckUnit]:
    """Every unit of the pair, locked, in id order. Under the judgment lock."""
    unit = SecurityCheckUnit
    return list(
        session.execute(
            select(unit)
            .where(unit.project_id == project_id, unit.check_type == check_type)
            .order_by(unit.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalars()
    )


def _decided_retirement_holds(
    session: Session, retiring: list[SecurityCheckUnit]
) -> set[tuple[uuid.UUID, uuid.UUID]]:
    """``(unit, run)`` of retirement holds a person already closed."""
    hold = SecurityFindingHold
    rows = session.execute(
        select(hold.unit_id, hold.run_id).where(
            hold.unit_id.in_([row.id for row in retiring]),
            hold.reason == judgment.HOLD_UNIT_RETIRED,
            hold.status != HOLD_OPEN,
        )
    ).all()
    return {(unit_id, run_id) for unit_id, run_id in rows}


def _is_portal_unit(row: SecurityCheckUnit) -> bool:
    return row.tool_family == PORTAL_TOOL_FAMILY


def _sweep_by_path(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    units: list[SecurityCheckUnit],
    retiring: list[SecurityCheckUnit],
) -> judgment.RetirementSweep:
    """:func:`services.security_finding_judgment.sweep_retired_units` once per
    path (unit 2b-11): a retiring portal unit counts only the portal's other
    active units as showing a finding elsewhere, an upload's unit only the
    uploads' units. Each path judges its own units (D2b-22): the upload's
    judgment never counts a portal unit, nor the portal's an upload's, so
    neither does a retirement."""
    targets = _targets(session, project_id, check_type)
    retiring_ids = {row.id for row in retiring}
    changes: list[judgment.TargetChange] = []
    holds: list[judgment.HoldToOpen] = []
    for portal in (False, True):
        mine = [row for row in retiring if _is_portal_unit(row) == portal]
        if not mine:
            continue
        part = judgment.sweep_retired_units(
            retiring=[
                judgment.UnitInfo(id=row.id, retired=False, current_run_id=row.current_run_id)
                for row in mine
            ],
            active_unit_ids=frozenset(
                row.id
                for row in units
                if row.retired_at is None
                and row.id not in retiring_ids
                and _is_portal_unit(row) == portal
            ),
            targets=targets,
        )
        changes.extend(part.target_changes)
        holds.extend(part.holds)
    return judgment.RetirementSweep(tuple(changes), tuple(holds))


def retire_units(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    units: list[SecurityCheckUnit],
    retiring_ids: set[uuid.UUID],
    *,
    kind: str,
    now: datetime,
    audit: AuditBatch,
    reason: str | None = None,
    actor_id: uuid.UUID | None = None,
) -> RetirementResult:
    """Retire ``retiring_ids`` among the pair's locked ``units`` and hold what
    only they show. ``kind`` is ``auto`` (the sweep) or ``manual`` (a Group
    Admin, with ``reason`` and ``actor_id``; unit 2a-10). The caller holds
    the judgment lock, flushes ``audit`` and commits.

    Retirement records no resolution. A retirement hold a person already
    closed on the same evidence (the unit's current run) is not opened again:
    a dismissed one returned its findings to ``present`` and the person's
    answer stands for that evidence; the findings stay present, and open,
    in the retired unit until a new baseline run brings it back (unit 2a-10
    decision, instead of a generation in the hold key).
    """
    retiring = [row for row in units if row.id in retiring_ids]
    sweep = _sweep_by_path(session, project_id, check_type, units, retiring)
    decided = _decided_retirement_holds(session, retiring)
    holds_to_open = [h for h in sweep.holds if (h.unit_id, h.run_id) not in decided]
    changes = [c for c in sweep.target_changes if (c.unit_id, c.evidence_run_id) not in decided]

    unit = SecurityCheckUnit
    result = RetirementResult()
    hold_ids: dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID] = {}
    for row in retiring:
        retired = session.execute(
            update(unit)
            .where(unit.id == row.id, unit.retired_at.is_(None))
            .values(
                retired_at=now,
                retired_kind=kind,
                retired_reason=reason,
                retired_by_user_id=actor_id,
                updated_at=now,
            )
            .returning(unit.id),
            execution_options={"synchronize_session": False},
        ).scalar_one_or_none()
        if retired is None:  # pragma: no cover - read under the lock
            continue
        result.units_retired += 1
        diff: dict[str, Any] = {
            "reason": "security_check_unit_retired",
            **unit_diff(row),
            "retired_kind": kind,
            "retired_at": now,
            "last_baseline_received_at": row.last_baseline_received_at,
        }
        if kind == AUTO:
            diff["retire_days"] = security_check_target_retire_days()
        else:
            diff.update(retired_reason=reason, retired_by_user_id=actor_id)
        audit.add("update", "security_check_units", row.id, diff)
        hold_ids.update(
            write_holds(session, row, [h for h in holds_to_open if h.unit_id == row.id], audit)
        )
    write_targets(session, project_id, check_type, changes, hold_ids)
    result.findings_held = len(changes)
    return result


__all__ = [
    "AUTO",
    "MANUAL",
    "RetirementResult",
    "locked_units",
    "pairs_with_due_units",
    "retire_due_units",
    "retire_units",
]
