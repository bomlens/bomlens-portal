# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Celery task: ``trustedoss.scan_followup`` (DevSecOps stage 4, unit 4-06).

Starts the follow-up scan ``services.scan_followup_service`` left for a ref,
once the ref is free. Shaped like ``tasks.webhook_capacity_retry``: a plain
sync session, a decision function testable without Celery, and a bounded
backoff (the same base, cap and attempt count) through ``autoretry_for``.

Each attempt, holding the ref's row (``FOR UPDATE SKIP LOCKED``, so two
attempts never start two scans):

  1. No row: another attempt already started the scan, or nothing is pending.
  2. A succeeded scan of the ref, created after the row's commit was last
     replaced, that covers it: it checked out that commit (``scanned_sha``),
     or it was unpinned and scanned the ref's head (``sha_source`` ref_head).
     The row is dropped. A failed scan, a pin of another commit, a fallback to
     the default branch or a scan with no recorded commit does not drop it.
  3. The active scan pins the same commit: covered; the row is dropped.
  4. Still a scan on the ref, or the capacity guard says no: wait and retry;
     after the last attempt the row is dropped and a warning logged (the next
     delivery for the ref queues a fresh one).
  5. Otherwise the scan starts (``enqueue_system_triggered_scan_sync``, the
     path every system scan takes) with the row's commit and the delivery's
     metadata plus ``followup: true``, and the row is removed in the same
     commit.

The switch is not read here. The row exists only for a delivery whose commit
was accepted while commit-pinned scans were on, and that delivery keeps its
pin (the same rule as the capacity retry).
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import String, and_, cast, delete, or_, select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import Project, Scan, ScanFollowup
from tasks.celery_app import celery_app
from tasks.webhook_capacity_retry import (
    _MAX_RETRY_ATTEMPTS,
    _RETRY_BACKOFF_MAX_SECONDS,
    RETRY_BACKOFF_BASE_SECONDS,
)

log = structlog.get_logger("tasks.scan_followup")


class _FollowupWaiting(Exception):
    """Internal retry signal: the ref is still busy and attempts remain."""


def _drop(session: Session, row_id: uuid.UUID) -> None:
    session.execute(delete(ScanFollowup).where(ScanFollowup.id == row_id))
    session.commit()


def process_followup(
    session: Session, *, project_id: uuid.UUID, ref: str | None, attempt: int
) -> dict[str, Any]:
    """One attempt; see the module docstring for the steps."""
    from services.scan_followup_service import OLDER_COMMITS_KEY, active_commit_stmt
    from services.scan_service import capacity_guard_reason_sync, enqueue_system_triggered_scan_sync

    row = session.execute(
        select(ScanFollowup)
        .where(ScanFollowup.project_id == project_id)
        .where(ScanFollowup.ref.is_not_distinct_from(ref))
        .with_for_update(skip_locked=True)
    ).scalar_one_or_none()
    if row is None:
        session.rollback()
        return {"outcome": "nothing_pending"}
    row_id, commit, waited_since = row.id, row.commit_sha, row.updated_at
    metadata = {**row.scan_metadata, "followup": True}
    metadata.pop(OLDER_COMMITS_KEY, None)

    project = session.get(Project, project_id)
    if project is not None and project.archived_at is not None:
        # Archiving disables new scans; restoring does not revive the row.
        _drop(session, row_id)
        log.info("scan_followup.project_archived", project_id=str(project_id), ref=ref)
        return {"outcome": "project_archived"}

    # Only a succeeded scan that covers the commit drops the follow-up: one
    # that checked out exactly this commit, or an unpinned one that scanned
    # the ref's head (sha_source ref_head) after the push. A failed scan, a
    # pin of another commit, a scan that fell back to the default branch
    # (ref_fallback) or one with no recorded commit (an upload) says nothing
    # about this commit. A scan of the same commit still queued or running is
    # the "covered" case below.
    newer = session.execute(
        select(Scan.id)
        .where(Scan.project_id == project_id)
        .where(Scan.ref.is_not_distinct_from(ref))
        .where(Scan.created_at > waited_since)
        .where(cast(Scan.status, String) == "succeeded")
        .where(
            or_(
                Scan.scanned_sha == commit,
                and_(Scan.requested_sha.is_(None), Scan.sha_source == "ref_head"),
            )
        )
        .limit(1)
    ).first()
    if newer is not None:
        _drop(session, row_id)
        log.info("scan_followup.superseded", project_id=str(project_id), ref=ref)
        return {"outcome": "superseded"}

    active = session.execute(active_commit_stmt(project_id, ref)).first()
    if active is not None and active.requested_sha == commit:
        _drop(session, row_id)
        return {"outcome": "covered"}

    reason = "active_scan" if active is not None else None
    if reason is None and project is not None:
        reason = capacity_guard_reason_sync(session, team_id=project.team_id)
    if project is None or reason is not None:
        if project is None or attempt >= _MAX_RETRY_ATTEMPTS:
            _drop(session, row_id)
            log.warning(
                "scan_followup.exhausted",
                project_id=str(project_id),
                ref=ref,
                reason=reason or "project_missing",
                attempts=attempt,
            )
            return {"outcome": "exhausted", "reason": reason or "project_missing"}
        session.rollback()
        return {"outcome": "waiting", "reason": reason}

    # Removed in the commit that creates the scan; a scan that loses the race
    # for the ref rolls the removal back with it, and the next attempt tries
    # again.
    session.execute(delete(ScanFollowup).where(ScanFollowup.id == row_id))
    scan_id = enqueue_system_triggered_scan_sync(
        session, project, metadata=metadata, commit_sha=commit
    )
    if scan_id is None:
        if attempt >= _MAX_RETRY_ATTEMPTS:
            _drop(session, row_id)
            return {"outcome": "exhausted", "reason": "active_scan"}
        return {"outcome": "waiting", "reason": "active_scan"}
    log.info(
        "scan_followup.enqueued",
        project_id=str(project_id),
        ref=ref,
        scan_id=str(scan_id),
        attempt=attempt,
    )
    return {"outcome": "enqueued", "scan_id": scan_id}


def _translate_result(result: dict[str, Any]) -> dict[str, Any]:
    if result["outcome"] == "waiting":
        raise _FollowupWaiting(result.get("reason", "unknown"))
    return result


@celery_app.task(  # type: ignore[misc]
    name="trustedoss.scan_followup",
    bind=True,
    autoretry_for=(_FollowupWaiting,),
    retry_backoff=RETRY_BACKOFF_BASE_SECONDS,
    retry_backoff_max=_RETRY_BACKOFF_MAX_SECONDS,
    retry_jitter=True,
    max_retries=_MAX_RETRY_ATTEMPTS,
)
def scan_followup_task(self: Any, *, project_id: str, ref: str | None) -> dict[str, Any]:
    """Thin Celery wrapper around :func:`process_followup`."""
    structlog.contextvars.bind_contextvars(task_name="scan_followup", project_id=project_id)
    try:
        with sync_session_scope() as session:
            result = process_followup(
                session,
                project_id=uuid.UUID(project_id),
                ref=ref,
                attempt=self.request.retries,
            )
        return _translate_result(result)
    finally:
        structlog.contextvars.unbind_contextvars("task_name", "project_id")


__all__ = ["process_followup", "scan_followup_task"]
