# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retention and stored gate verdicts (stage 4, unit 4-10). Sync
SQLAlchemy, for the Celery worker.

Two directions:

* Evidence pins. A head verdict inside its repost window
  (``GATE_VERDICT_REPOST_WINDOW_DAYS`` from ``created_at``, or from the
  start carried over a change of counts only) keeps the scan and the security check
  runs it names out of every retention sweep: :func:`scan_pinned_by_verdict`
  for ``tasks.scan_retention`` (both reclaim steps, the 4-06 retirement of
  older pinned commits included) and :func:`pinned_run_ids` for
  ``services.security_check_retention`` (content and run rows). Past the
  window only the verdict's per-gate JSON is kept (revision 1 of the stage 3
  plan), and a verdict whose evidence went keeps its state.
* Verdict rows. Rows older than ``AUDIT_LOG_RETENTION_DAYS`` are removed
  (D4-13), each with an explicit audit row since a Core ``DELETE`` passes no
  ORM listener. A head goes too once it is also outside the repost window
  (it no longer pins anything, and nothing reposts it). ``0`` keeps every
  row.

Racing a verdict write. :func:`record_verdict
<services.gate_verdict_service.record_verdict>` takes the head lock, then
``FOR KEY SHARE`` of the evidence scan, then of the runs. A sweep never waits
on any of these: it locks the verdict rows its delete would touch and the
scans or runs it removes ``FOR UPDATE SKIP LOCKED`` (verdict rows first, the
same order), so evidence a verdict is being written on is passed over, and a
verdict that comes after the sweep's lock waits for its commit and finds the
row gone. The pin is checked again in the ``DELETE`` itself, whose snapshot
is taken after the locks: a verdict committed between the sweep's read and
its lock is seen there.

With no verdict rows every predicate here is empty and the sweeps remove
exactly what they removed before.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ColumnElement, String, any_, cast, delete, exists, func, or_, select
from sqlalchemy.orm import Session

from core.config import audit_log_retention_days, gate_verdict_repost_window_days
from models import AuditLog, GateVerdict, Project, Scan, SecurityCheckRun

log = structlog.get_logger("gate_verdict.retention")

#: Verdict rows removed by one transaction.
PRUNE_BATCH = 1000
#: ``audit_logs.request_id`` of the rows the prune writes.
AUDIT_REQUEST_ID = "gate_verdict_retention"


def repost_cutoff(now: datetime) -> datetime:
    """A head verdict whose window started at or after this still pins its
    evidence."""
    return now - timedelta(days=gate_verdict_repost_window_days())


def _pinning(now: datetime) -> tuple[ColumnElement[bool], ...]:
    return (GateVerdict.is_head.is_(True), GateVerdict.window_open(repost_cutoff(now)))


def scan_pinned_by_verdict(now: datetime) -> ColumnElement[bool]:
    """SQL condition on ``scans``: a head verdict inside the window names it, for
    its result or for another ref the commit was asked for. Two subqueries, so that
    each uses its index."""
    entry = func.jsonb_build_array(func.jsonb_build_object("scan_id", cast(Scan.id, String)))
    return or_(
        exists(
            select(GateVerdict.id).where(GateVerdict.evidence_scan_id == Scan.id, *_pinning(now))
        ),
        exists(
            select(GateVerdict.id).where(
                GateVerdict.asked_refs.is_not(None),
                GateVerdict.asked_refs.contains(entry),
                *_pinning(now),
            )
        ),
    )


def run_pinned_by_verdict(now: datetime) -> ColumnElement[bool]:
    """SQL condition on ``security_check_runs``: a head verdict inside the
    window names it."""
    return exists(
        select(GateVerdict.id).where(
            SecurityCheckRun.id == any_(GateVerdict.evidence_run_ids), *_pinning(now)
        )
    )


def lock_removable_scans(
    session: Session, scan_ids: Sequence[uuid.UUID], now: datetime
) -> list[uuid.UUID]:
    """Of ``scan_ids``, the scans this transaction may delete, locked.

    First the verdict rows naming them (their ``evidence_scan_id`` is set to
    NULL by the delete) ``FOR UPDATE SKIP LOCKED``: a scan named by a verdict
    row another transaction holds is left out. Then the scans themselves, not
    pinned, ``FOR UPDATE SKIP LOCKED``: a scan a verdict is being written on
    is held ``FOR KEY SHARE`` and left out, one it only names in ``asked_refs``
    included. Never waits. The caller deletes
    with :func:`scan_pinned_by_verdict` in the ``DELETE`` too.
    """
    if not scan_ids:
        return []
    wanted = list(scan_ids)
    held = set(
        session.execute(
            select(GateVerdict.id)
            .where(GateVerdict.evidence_scan_id.in_(wanted))
            .with_for_update(skip_locked=True)
        ).scalars()
    )
    blocked = {
        row.evidence_scan_id
        for row in session.execute(
            select(GateVerdict.id, GateVerdict.evidence_scan_id).where(
                GateVerdict.evidence_scan_id.in_(wanted)
            )
        )
        if row.id not in held
    }
    free = [i for i in wanted if i not in blocked]
    if not free:
        return []
    locked = set(
        session.execute(
            select(Scan.id)
            .where(Scan.id.in_(free), ~scan_pinned_by_verdict(now))
            .with_for_update(of=Scan, skip_locked=True)
        ).scalars()
    )
    return [i for i in free if i in locked]


def pinned_run_ids(session: Session, project_id: uuid.UUID, now: datetime) -> set[uuid.UUID]:
    """Security check runs of the project a head verdict inside the window
    names."""
    statement = select(func.unnest(GateVerdict.evidence_run_ids)).where(
        GateVerdict.project_id == project_id, *_pinning(now)
    )
    return set(session.execute(statement).scalars())


def _prunable(cutoff: datetime, now: datetime) -> ColumnElement[bool]:
    return (GateVerdict.created_at < cutoff) & or_(
        GateVerdict.is_head.is_(False), ~GateVerdict.window_open(repost_cutoff(now))
    )


def prune_old_verdicts(session: Session, *, retention_days: int | None = None) -> int:
    """Remove verdict rows older than the audit log retention: every
    non-head row, and a head once it is also outside the repost window.
    With the last verdict of a commit goes the list of refs it was asked for
    (``asked_refs``): a later request for the commit starts a new one.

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
                GateVerdict.is_head,
                GateVerdict.target_state,
                GateVerdict.created_at,
            )
            .where(_prunable(cutoff, now))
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
        # The rule is checked again in the DELETE, so the read and the delete
        # cannot disagree.
        deleted = set(
            session.execute(
                delete(GateVerdict)
                .where(GateVerdict.id.in_([row.id for row in rows]), _prunable(cutoff, now))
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
            "is_head": row.is_head,
            "target_state": row.target_state,
            "created_at": row.created_at.isoformat(),
        },
    )


__all__ = [
    "AUDIT_REQUEST_ID",
    "PRUNE_BATCH",
    "lock_removable_scans",
    "pinned_run_ids",
    "prune_old_verdicts",
    "repost_cutoff",
    "run_pinned_by_verdict",
    "scan_pinned_by_verdict",
]
