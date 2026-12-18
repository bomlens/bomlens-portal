# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A new SCA or container pair starts finalized once the installation has
converged (stage 2b-16b).

Before stage 2b-17 drops the scan rows' verdict columns, every pair
``(project, package gate)`` must read its verdict from the finding layer.
The cutover and the finalize (:mod:`services.sca_verdict_cutover`) move the
pairs that exist; a pair that appears later (a new project, a first
container scan of an old one) would otherwise start on the scan rows and
need the old path again.

The rule: while the cutover is on (``SCA_VERDICT_CUTOVER_ENABLED``), the
installation is armed with the ``SECURITY_FINDING_STATES_ENABLED`` value in
force, and a pass has found every pair cut over or finalized
(``sca_verdict_cutover_arming.converged_at``, which a reverse sync clears),
a pair whose scans hold no
snapshot row yet starts finalized, ``sca_verdict_finalized_reason =
'new_pair'``, at the first save of one of its scans
(:meth:`services.vulnerability_matching.FindingReconciler._pair_cut_over`),
under the pair's judgment lock the save already holds, before any of its
rows is written. Nothing is on the scan rows, so nothing has to move and no
first resolution is owed: the scan's rows are written as a cut-over pair's,
linked in the same save, and the first baseline scan is judged live
(2b-09a), which opens what it shows and starts the SLA.

Why only after convergence: before it, an installation that has not armed
the cutover keeps every pair on the scan rows, and an armed one cuts a new
pair over at the next beat pass with a first resolution as any other. Why
only with no snapshot row: a pair that has some (a scan saved before
convergence, an older project) has something to move, which is the
cutover's or the finalize's. A pair whose scans all finished with no
finding gets no save of a row and is finalized by the beat instead
(:func:`services.sca_verdict_cutover.run_finalize`), with the same reason.

One system audit row per pair (``event = pair_finalized``).
"""

from __future__ import annotations

import uuid

import structlog
from sqlalchemy import exists, func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.config import sca_verdict_cutover_enabled, security_finding_states_enabled
from models import (
    AuditLog,
    Project,
    Scan,
    ScaVerdictCutoverArming,
    SecurityCheckJudgmentState,
    VulnerabilityFinding,
)
from models.security_finding_vocab import PACKAGE_CHECK_TYPES, SCA_VERDICT_NEW_PAIR
from services.sca_verdict import scan_gate

log = structlog.get_logger("services.sca_verdict_new_pair")

J = SecurityCheckJudgmentState
#: ``diff.reason`` of the audit row, the cutover's.
AUDIT_REASON = "sca_verdict_cutover"


def start_finalized(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """Start the pair finalized when the module docstring's rule holds.

    The caller holds the pair's judgment lock and has written no snapshot
    row of the pair in this transaction. Returns whether the pair is now
    finalized (False: the rule does not hold, or the pair was cut over or
    finalized already, which the caller reads itself)."""
    if check_type not in PACKAGE_CHECK_TYPES or not sca_verdict_cutover_enabled():
        return False
    marker = session.execute(
        select(ScaVerdictCutoverArming.converged_at, ScaVerdictCutoverArming.pair_counts).where(
            ScaVerdictCutoverArming.id == 1
        )
    ).one_or_none()
    if marker is None or marker[0] is None:
        return False
    # Armed with the finding workflow setting in force now, as the beat
    # requires (services.sca_verdict_cutover_arming.is_armed).
    if (marker[1] or {}).get("states_enabled") is not security_finding_states_enabled():
        return False
    holds_rows = session.execute(
        select(
            exists().where(
                VulnerabilityFinding.scan_id == Scan.id,
                Scan.project_id == project_id,
                scan_gate(Scan.kind) == check_type,
            )
        )
    ).scalar()
    if holds_rows:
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
