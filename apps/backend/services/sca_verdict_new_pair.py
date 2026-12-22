# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A new SCA or container pair starts finalized (stage 2b-16b, 2b-17).

Every pair ``(project, package gate)`` reads its verdict from the finding
layer; since migration 0117 there is nowhere else. A pair that appears (a
new project, a first container scan of an old one) is marked at the first
save of one of its scans
(:meth:`services.vulnerability_matching.FindingReconciler._pair_cut_over`),
under the pair's judgment lock the save already holds, before any of its
rows is written: ``sca_verdict_cutover_at`` and
``sca_verdict_finalized_reason = 'new_pair'``. Nothing has to move and no
first resolution is owed; the first baseline scan is judged live (2b-09a),
which opens what it shows and starts the SLA.

Until 0.31.0 this waited for the installation to converge and for the
cutover to be on, because a pair could still keep its verdict on the scan
rows; those columns are gone, so every package pair qualifies.

One system audit row per pair (``event = pair_finalized``).
"""

from __future__ import annotations

import uuid

import structlog
from sqlalchemy import func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from models import (
    AuditLog,
    Project,
    SecurityCheckJudgmentState,
)
from models.security_finding_vocab import PACKAGE_CHECK_TYPES, SCA_VERDICT_NEW_PAIR

log = structlog.get_logger("services.sca_verdict_new_pair")

J = SecurityCheckJudgmentState
#: ``diff.reason`` of the audit row, the cutover's.
AUDIT_REASON = "sca_verdict_cutover"


def start_finalized(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """Start a package pair finalized unless it has a cutover time already.

    The caller holds the pair's judgment lock. Returns whether this call
    marked it (False for another gate, or a pair marked before)."""
    if check_type not in PACKAGE_CHECK_TYPES:
        return False
    # Read first: the upsert locks the pair's row even when its WHERE keeps it
    # as it is, and every save would hold that row while it writes findings
    # (lock order: services.priority_debt). Under the lock nobody else marks it.
    marked = session.execute(
        select(J.sca_verdict_cutover_at).where(
            J.project_id == project_id, J.check_type == check_type
        )
    ).scalar_one_or_none()
    if marked is not None:
        return False
    started = session.execute(
        pg_insert(J)
        .values(
            project_id=project_id,
            check_type=check_type,
            sca_verdict_cutover_at=func.now(),
            sca_verdict_finalized_reason=SCA_VERDICT_NEW_PAIR,
        )
        .on_conflict_do_update(
            constraint="pk_security_check_judgment_states",
            set_={
                "sca_verdict_cutover_at": func.now(),
                "sca_verdict_finalized_reason": SCA_VERDICT_NEW_PAIR,
                "sca_verdict_cutover_refusal": None,
                "sca_verdict_cutover_refused_at": None,
                "sca_verdict_cutover_refusal_basis": None,
                "sca_verdict_left_state": None,
                "sca_verdict_left_since": None,
                "updated_at": func.now(),
            },
            where=J.sca_verdict_cutover_at.is_(None),
        )
        .returning(J.sca_verdict_cutover_at)
    ).scalar()
    if started is None:
        return False
    team_id = session.execute(select(Project.team_id).where(Project.id == project_id)).scalar()
    session.execute(
        insert(AuditLog).values(
            actor_user_id=None,
            group_id=team_id,
            action="update",
            target_table=J.__tablename__,
            target_id=f"{project_id}:{check_type}",
            diff={
                "reason": AUDIT_REASON,
                "event": "pair_finalized",
                "finalized_reason": SCA_VERDICT_NEW_PAIR,
                "invoked_by": "scan_save",
                "project_id": str(project_id),
                "check_type": check_type,
                "sca_verdict_cutover_at": started.isoformat(),
                "system_action": True,
            },
        )
    )
    log.info(
        "sca_verdict_cutover.new_pair_finalized",
        project_id=str(project_id),
        check_type=check_type,
    )
    return True


__all__ = ["AUDIT_REASON", "start_finalized"]
