# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retention and stored gate verdicts (stage 4, unit 4-10). Sync
SQLAlchemy, for the Celery worker.

Two directions:

* Evidence pins. A head verdict created inside the repost window
  (``GATE_VERDICT_REPOST_WINDOW_DAYS``) keeps the scan and the security check
  runs it names out of every retention sweep: :func:`scan_pinned_by_verdict`
  for ``tasks.scan_retention`` (both reclaim steps, the 4-06 retirement of
  older pinned commits included) and :func:`pinned_run_ids` for
  ``services.security_check_retention`` (content and run rows). Past the
  window only the verdict's per-gate JSON is kept (revision 1 of the stage 3
  plan), and a verdict whose evidence went keeps its state.
* Verdict rows. Non-head rows older than ``AUDIT_LOG_RETENTION_DAYS`` are
  removed (D4-13), each with an explicit audit row since a Core ``DELETE``
  passes no ORM listener. Head rows stay: each is the answer in force for
  its commit. ``0`` keeps every row.

With no verdict rows every predicate here is empty and the sweeps remove
exactly what they removed before.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, delete, exists, func, select
from sqlalchemy.orm import Session

from core.config import audit_log_retention_days, gate_verdict_repost_window_days
from models import AuditLog, GateVerdict, Project, Scan

log = structlog.get_logger("gate_verdict.retention")

#: Verdict rows removed by one transaction.
PRUNE_BATCH = 1000
#: ``audit_logs.request_id`` of the rows the prune writes.
AUDIT_REQUEST_ID = "gate_verdict_retention"


def repost_cutoff(now: datetime) -> datetime:
    """A head verdict created at or after this still pins its evidence."""
    return now - timedelta(days=gate_verdict_repost_window_days())


def _pinning(now: datetime) -> tuple[ColumnElement[bool], ...]:
    return (GateVerdict.is_head.is_(True), GateVerdict.created_at >= repost_cutoff(now))


def scan_pinned_by_verdict(now: datetime) -> ColumnElement[bool]:
    """SQL condition on ``scans``: a head verdict inside the window names it."""
    return exists(
        select(GateVerdict.id).where(GateVerdict.evidence_scan_id == Scan.id, *_pinning(now))
    )


def pinned_run_ids(session: Session, project_id: uuid.UUID, now: datetime) -> set[uuid.UUID]:
    """Security check runs of the project a head verdict inside the window
    names."""
    statement = select(func.unnest(GateVerdict.evidence_run_ids)).where(
        GateVerdict.project_id == project_id, *_pinning(now)
    )
    return set(session.execute(statement).scalars())


def prune_old_verdicts(session: Session, *, retention_days: int | None = None) -> int:
    """Remove non-head verdict rows older than the audit log retention.

    Commits after each batch. Returns how many rows went.
    """
    days = audit_log_retention_days() if retention_days is None else retention_days
    if days <= 0:
        return 0
    removed = 0
    while True:
        now = session.execute(select(func.now())).scalar_one()
        cutoff = now - timedelta(days=days)
        rows = session.execute(
            select(
                GateVerdict.id,
                GateVerdict.project_id,
                GateVerdict.commit_sha,
                GateVerdict.status_name,
                GateVerdict.target_state,
                GateVerdict.created_at,
            )
            .where(GateVerdict.is_head.is_(False), GateVerdict.created_at < cutoff)
            .order_by(GateVerdict.created_at, GateVerdict.id)
            .limit(PRUNE_BATCH)
            .with_for_update(skip_locked=True)
        ).all()
        if not rows:
            session.commit()
            return removed
        teams: dict[uuid.UUID, uuid.UUID] = {
            project_id: team_id
            for project_id, team_id in session.execute(
                select(Project.id, Project.group_id).where(
                    Project.id.in_({row.project_id for row in rows})
                )
            )
        }
        # The head is re-checked in the DELETE: a row is never promoted back,
        # but the predicate costs nothing and keeps the rule in one place.
        deleted = set(
            session.execute(
                delete(GateVerdict)
                .where(
                    GateVerdict.id.in_([row.id for row in rows]),
                    GateVerdict.is_head.is_(False),
                )
                .returning(GateVerdict.id),
                execution_options={"synchronize_session": False},
            ).scalars()
        )
        for row in rows:
            if row.id in deleted:
                session.add(_audit_row(row, teams.get(row.project_id), days))
        session.commit()
        removed += len(deleted)
        log.info("gate_verdict.retention.batch", deleted=len(deleted), retention_days=days)
        # A batch that removed nothing would be read again: stop instead.
        if not deleted or len(rows) < PRUNE_BATCH:
            return removed


def _audit_row(row: Any, team_id: uuid.UUID | None, days: int) -> AuditLog:
    return AuditLog(
        action="delete",
        target_table="gate_verdicts",
        target_id=str(row.id),
        actor_user_id=None,  # system actor: the retention beat
        team_id=team_id,
        request_id=AUDIT_REQUEST_ID,
        diff={
            "reason": "retention",
            "retention_days": days,
            "project_id": str(row.project_id),
            "commit_sha": row.commit_sha,
            "status_name": row.status_name,
            "target_state": row.target_state,
            "created_at": row.created_at.isoformat(),
        },
    )


__all__ = [
    "AUDIT_REQUEST_ID",
    "PRUNE_BATCH",
    "pinned_run_ids",
    "prune_old_verdicts",
    "repost_cutoff",
    "scan_pinned_by_verdict",
]
