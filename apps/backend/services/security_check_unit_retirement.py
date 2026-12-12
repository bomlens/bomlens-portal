# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Automatic retirement of verdict units (stage 2a, R2). Sync SQLAlchemy.

A unit that has had no baseline run for ``SECURITY_CHECK_TARGET_RETIRE_DAYS``
is retired: the unit row records it (``retired_kind = 'auto'``), and the
findings only that unit still shows are held for a person
(``held(unit_retired)``) instead of being resolved. Retention follows the
stored retirement. A later baseline run brings the unit back (the ingest
path). Nothing here records a resolution.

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
from models import SecurityCheckUnit, SecurityFinding, SecurityFindingTarget
from services import security_finding_judgment as judgment
from services.security_check_ingest_service import acquire_judgment_lock
from services.security_finding_ingest import (
    AuditBatch,
    team_of,
    unit_diff,
    write_holds,
    write_targets,
)

log = structlog.get_logger("security_check.unit_retirement")

AUTO = "auto"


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
    unit = SecurityCheckUnit
    units = list(
        session.execute(
            select(unit)
            .where(unit.project_id == project_id, unit.check_type == check_type)
            .order_by(unit.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalars()
    )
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
    result = RetirementResult()
    if not due:
        return result
    retiring = [row for row in units if row.id in due]
    sweep = judgment.sweep_retired_units(
        retiring=[
            judgment.UnitInfo(id=row.id, retired=False, current_run_id=row.current_run_id)
            for row in retiring
        ],
        active_unit_ids=frozenset(
            row.id for row in units if row.retired_at is None and row.id not in due
        ),
        targets=_targets(session, project_id, check_type),
    )

    audit = AuditBatch(team_of(session, project_id))
    hold_ids: dict[tuple[uuid.UUID, uuid.UUID, str], uuid.UUID] = {}
    for row in retiring:
        retired = session.execute(
            update(unit)
            .where(unit.id == row.id, unit.retired_at.is_(None))
            .values(retired_at=now, retired_kind=AUTO, updated_at=now)
            .returning(unit.id),
            execution_options={"synchronize_session": False},
        ).scalar_one_or_none()
        if retired is None:  # pragma: no cover - read under the lock
            continue
        result.units_retired += 1
        audit.add(
            "update",
            "security_check_units",
            row.id,
            {
                "reason": "security_check_unit_retired",
                **unit_diff(row),
                "retired_kind": AUTO,
                "retired_at": now,
                "last_baseline_received_at": row.last_baseline_received_at,
                "retire_days": security_check_target_retire_days(),
            },
        )
        holds = [hold for hold in sweep.holds if hold.unit_id == row.id]
        hold_ids.update(write_holds(session, row, holds, audit))
    write_targets(session, project_id, check_type, sweep.target_changes, hold_ids)
    result.findings_held = len(sweep.target_changes)
    audit.flush(session)
    return result


__all__ = [
    "AUTO",
    "RetirementResult",
    "pairs_with_due_units",
    "retire_due_units",
]
