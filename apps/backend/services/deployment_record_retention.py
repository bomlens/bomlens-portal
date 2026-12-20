# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retention of deployment records (stage 3, unit 3-14). Sync SQLAlchemy,
for the Celery worker.

The rule of the stored gate verdicts (unit 4-10, D4-13), the nearest table
of the same kind: history older than ``AUDIT_LOG_RETENTION_DAYS`` goes, each
removed row with an explicit audit row since a Core ``DELETE`` passes no ORM
listener; ``0`` keeps every row. A current record (the newest of its
``(service_id, project_id, environment)``) is never removed here, however
old: it is what the priority reads and what the service page shows. It goes
when a newer record replaces it and that one ages out in turn, or with its
service or project.

Racing a report: a report only inserts. A row that is not current stays not
current, so the rule read before the ``DELETE`` holds inside it; the rule is
checked again in the ``DELETE`` anyway, and rows are locked ``FOR UPDATE
SKIP LOCKED`` so two sweeps never wait on each other.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, and_, delete, exists, func, or_, select
from sqlalchemy.orm import Session, aliased

from core.config import audit_log_retention_days
from models import AuditLog, DeploymentRecord, Project

log = structlog.get_logger("deployment_record.retention")

DR = DeploymentRecord

#: Rows removed by one transaction.
PRUNE_BATCH = 1000
#: ``audit_logs.request_id`` of the rows the prune writes.
AUDIT_REQUEST_ID = "deployment_record_retention"


def _replaced() -> ColumnElement[bool]:
    """A newer record of the same (service, project, environment) exists."""
    newer = aliased(DeploymentRecord, name="newer")
    return exists(
        select(newer.id).where(
            newer.service_id == DR.service_id,
            newer.project_id == DR.project_id,
            newer.environment == DR.environment,
            or_(
                newer.reported_at > DR.reported_at,
                and_(newer.reported_at == DR.reported_at, newer.id > DR.id),
            ),
        )
    )


def _prunable(cutoff: Any) -> ColumnElement[bool]:
    return and_(DR.reported_at < cutoff, _replaced())


def prune_old_records(session: Session, *, retention_days: int | None = None) -> int:
    """Remove replaced records older than the audit log retention. Commits
    after each batch. Returns how many rows went."""
    days = audit_log_retention_days() if retention_days is None else retention_days
    if days <= 0:
        return 0
    removed = 0
    while True:
        now = session.execute(select(func.now())).scalar_one()
        cutoff = now - timedelta(days=days)
        rows = session.execute(
            select(
                DR.id,
                DR.service_id,
                DR.project_id,
                DR.environment,
                DR.scan_id,
                DR.release_label,
                DR.source,
                DR.reported_at,
            )
            .where(_prunable(cutoff))
            .order_by(DR.reported_at, DR.id)
            .limit(PRUNE_BATCH)
            .with_for_update(of=DR, skip_locked=True)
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
        deleted = set(
            session.execute(
                delete(DR)
                .where(DR.id.in_([row.id for row in rows]), _prunable(cutoff))
                .returning(DR.id),
                execution_options={"synchronize_session": False},
            ).scalars()
        )
        for row in rows:
            if row.id in deleted:
                session.add(_audit_row(row, teams.get(row.project_id), days))
        session.commit()
        removed += len(deleted)
        log.info("deployment_record.retention.batch", deleted=len(deleted), retention_days=days)
        # A batch that removed nothing would be read again: stop instead.
        if not deleted or len(rows) < PRUNE_BATCH:
            return removed


def _audit_row(row: Any, team_id: uuid.UUID | None, days: int) -> AuditLog:
    return AuditLog(
        action="delete",
        target_table="deployment_records",
        target_id=str(row.id),
        actor_user_id=None,  # system actor: the retention beat
        team_id=team_id,
        request_id=AUDIT_REQUEST_ID,
        diff={
            "reason": "retention",
            "retention_days": days,
            "service_id": str(row.service_id),
            "project_id": str(row.project_id),
            "environment": row.environment,
            "scan_id": str(row.scan_id) if row.scan_id else None,
            "release_label": row.release_label,
            "source": row.source,
            "reported_at": row.reported_at.isoformat(),
        },
    )


__all__ = ["AUDIT_REQUEST_ID", "PRUNE_BATCH", "prune_old_records"]
