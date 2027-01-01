# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Follow-up scans for a newer pinned commit (DevSecOps stage 4, unit 4-06).

A delivery that names commit B while a scan of a different commit holds its
ref used to end as ``skipped_active_scan``: B never got a verdict. A delivery
whose commit was accepted (``services.scan_service.system_requested_sha``,
which reads ``COMMIT_PINNED_SCANS_ENABLED``) now leaves one row in
``scan_followups`` for the ref instead, and ``tasks.scan_followup`` starts the
scan once the ref is free, retrying with backoff like
``tasks.webhook_capacity_retry`` does for a capacity skip.

  - At most one pending follow-up per ref, unique on ``(project_id, ref)``. A
    later delivery replaces its commit, unless that names a commit known to be
    before the waiting one.
  - None when the active scan already pins the same commit: that scan covers
    it.
  - None for a delivery without an accepted commit, which is every delivery
    accepted while the switch was off: those keep the old behaviour.

The rows are written through Core statements. They are bookkeeping for a scan
that does not exist yet; the scan itself is audited when the task creates it.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import Select, Update, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import ReturningInsert

from models import Scan, ScanFollowup
from services.scan_service import accepted_commit_sha, normalize_ref

log = structlog.get_logger("services.scan_followup")


def followup_target(metadata: dict[str, Any]) -> tuple[str | None, str] | None:
    """``(normalized ref, commit)`` a skipped delivery would follow up, or None."""
    commit = accepted_commit_sha(metadata.get("commit_sha"))
    if commit is None:
        return None
    raw_ref = metadata.get("ref")
    return normalize_ref(raw_ref if isinstance(raw_ref, str) else None), commit


def active_commit_stmt(project_id: uuid.UUID, ref: str | None) -> Select[tuple[str | None]]:
    """The commit the queued or running scan of the ref pinned (one row, or none)."""
    return (
        select(Scan.requested_sha)
        .where(Scan.project_id == project_id)
        .where(Scan.ref.is_not_distinct_from(ref))
        .where(Scan.status.in_(("queued", "running")))
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


#: In the waiting row's metadata: commits of the ref known to be before its commit.
#: Not part of the scan that follows.
OLDER_COMMITS_KEY = "older_commits"
_MAX_OLDER_COMMITS = 50


def _insert(
    project_id: uuid.UUID, ref: str | None, commit: str, metadata: dict[str, Any]
) -> ReturningInsert[tuple[uuid.UUID]]:
    previous = metadata.get("previous_commit_sha")
    return (
        pg_insert(ScanFollowup)
        .values(
            project_id=project_id,
            ref=ref,
            commit_sha=commit,
            scan_metadata={**metadata, OLDER_COMMITS_KEY: [previous] if previous else []},
        )
        .on_conflict_do_nothing(constraint="uq_scan_followups_project_ref")
        .returning(ScanFollowup.id)
    )


def _waiting(project_id: uuid.UUID, ref: str | None) -> Select[Any]:
    return (
        select(ScanFollowup.id, ScanFollowup.commit_sha, ScanFollowup.scan_metadata)
        .where(ScanFollowup.project_id == project_id, ScanFollowup.ref.is_not_distinct_from(ref))
        .with_for_update()
    )


def _replace(row: Any, commit: str, metadata: dict[str, Any]) -> Update | None:
    """The delivery in place of the waiting one, or None when it names a commit that
    the ref has left behind. A push and its pull request are two deliveries, and
    they do not arrive in the order of the commits."""
    older = list(row.scan_metadata.get(OLDER_COMMITS_KEY) or ())
    previous = metadata.get("previous_commit_sha")
    # From the waiting commit back to an earlier one: a forced push.
    if commit in older and previous != row.commit_sha:
        return None
    # Only what a delivery names as its previous commit is known to be older. The
    # waiting one may have arrived late itself.
    known = dict.fromkeys(x for x in (*older, previous) if x and x != commit)
    return (
        update(ScanFollowup)
        .where(ScanFollowup.id == row.id)
        .values(
            commit_sha=commit,
            scan_metadata={**metadata, OLDER_COMMITS_KEY: list(known)[-_MAX_OLDER_COMMITS:]},
            updated_at=func.now(),
        )
    )


async def queue_followup_scan_async(
    session: AsyncSession, *, project_id: uuid.UUID, metadata: dict[str, Any]
) -> bool:
    """Leave the follow-up for a delivery the active scan turned away.

    Returns True when a follow-up is pending for the ref afterwards. Commits.
    """
    target = followup_target(metadata)
    if target is None:
        return False
    ref, commit = target
    active = (await session.execute(active_commit_stmt(project_id, ref))).first()
    if active is not None and active.requested_sha == commit:
        return False
    while await session.scalar(_insert(project_id, ref, commit, metadata)) is None:
        row = (await session.execute(_waiting(project_id, ref))).first()
        if row is None:
            continue  # Taken in between.
        replacement = _replace(row, commit, metadata)
        if replacement is not None:
            await session.execute(replacement)
        break
    await session.commit()
    dispatch_followup(project_id=project_id, ref=ref)
    return True


def queue_followup_scan_sync(
    session: Session, *, project_id: uuid.UUID, metadata: dict[str, Any]
) -> bool:
    """Sync twin of :func:`queue_followup_scan_async`, for the capacity retry."""
    target = followup_target(metadata)
    if target is None:
        return False
    ref, commit = target
    active = session.execute(active_commit_stmt(project_id, ref)).first()
    if active is not None and active.requested_sha == commit:
        return False
    while session.scalar(_insert(project_id, ref, commit, metadata)) is None:
        row = session.execute(_waiting(project_id, ref)).first()
        if row is None:
            continue  # Taken in between.
        replacement = _replace(row, commit, metadata)
        if replacement is not None:
            session.execute(replacement)
        break
    session.commit()
    dispatch_followup(project_id=project_id, ref=ref)
    return True


def dispatch_followup(*, project_id: uuid.UUID, ref: str | None) -> None:
    """Schedule ``tasks.scan_followup`` for the ref; best-effort, never raises.

    Each delivery schedules a task, but they all look up the one row for the
    ref: the first to find the ref free starts the scan and removes the row,
    and the rest find nothing to do. A lost dispatch is therefore covered by
    the next delivery for the ref.
    """
    from tasks.scan_followup import scan_followup_task
    from tasks.webhook_capacity_retry import RETRY_BACKOFF_BASE_SECONDS

    try:
        scan_followup_task.apply_async(
            kwargs={"project_id": str(project_id), "ref": ref},
            countdown=RETRY_BACKOFF_BASE_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 - the delivery's answer must not fail
        log.warning(
            "scan_followup.dispatch_failed",
            project_id=str(project_id),
            ref=ref,
            error=str(exc)[:200],
        )


__all__ = [
    "OLDER_COMMITS_KEY",
    "active_commit_stmt",
    "dispatch_followup",
    "followup_target",
    "queue_followup_scan_async",
    "queue_followup_scan_sync",
]
