# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Clean up what source matches leave behind.

Part of the six-hourly ``tasks.scan_source_cleaner``. Each step commits its own
work, and running it again finishes what a run that was cut short left.

* The files of a review go 30 days after a newer one of the same ref and origin
  took its place. The latest review of each keeps its files.
* Over :data:`MAX_TOTAL_BYTES`, replaced reviews go early, oldest first, then the
  latest ones of refs other than the default branch. The default branch's latest
  stays, and so does what :func:`held_for_approval` names.
* The review row stays and says its files were deleted. Evidence and results are
  not touched by either.
* The evidence of a ref goes when no scan of the ref is left. That of the default
  branch stays as long as the project.
* A folder no row accounts for goes after a day.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import (
    ColumnElement,
    String,
    and_,
    cast,
    delete,
    exists,
    false,
    func,
    literal,
    or_,
    select,
)

from core.db import sync_session_scope
from models import Project, Scan
from models.source_match import SourceMatchEvidence, SourceMatchReview
from services.baseline_scan import REF_WHITESPACE
from services.source_match import default_branch_name, last_fetched_branch, on_default_branch
from services.source_match_files import TEMP_PREFIX, remove_folder, review_dir, reviews_root

log = structlog.get_logger("source_match.retention")

MAX_TOTAL_BYTES: Final = 5 * 1024**3
#: Files are in place before their row is committed.
UNRECORDED_MIN_AGE: Final = timedelta(hours=24)

_ACTIVE = ("queued", "running")


def held_for_approval() -> ColumnElement[bool]:
    """Reviews whose files somebody's pending approval still needs. There is no
    such approval yet; every deletion below already asks."""
    return false()


def sweep(now: datetime) -> dict[str, int]:
    """Run every step. One that fails does not keep the others from running."""
    counts: dict[str, int] = {}
    for name, step in (
        ("expired", _delete_expired_files),
        ("over_limit", _delete_over_limit),
        ("evidence", _delete_evidence_of_gone_refs),
        ("unrecorded", _delete_unrecorded_folders),
    ):
        try:
            counts[name] = step(now)
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 - the other steps still run; logged as an error
            log.error("source_match_cleanup_step_failed", step=name, exc_info=True)
    if any(counts.values()):
        log.info("source_match_cleanup_done", **counts)
    return counts


def _not_in_use() -> ColumnElement[bool]:
    """Not held, and not the review of a scan that is still running."""
    running = exists().where(
        Scan.id == SourceMatchReview.scan_id, cast(Scan.status, String).in_(_ACTIVE)
    )
    return ~or_(held_for_approval(), running)


def _delete_files(review_id: uuid.UUID, *conditions: Any) -> bool:
    """Delete a review's files, then say so on its row.

    In this order a run that stops in between leaves a row that still claims its
    files, and the next run deletes nothing and corrects the row. The other way
    round, the row would say deleted while the files stayed.
    """
    with sync_session_scope() as session:
        review = session.scalars(
            select(SourceMatchReview)
            .where(
                SourceMatchReview.id == review_id,
                SourceMatchReview.files_deleted_at.is_(None),
                _not_in_use(),
                *conditions,
            )
            .with_for_update(skip_locked=True)
        ).first()
        if review is None:
            return False
        if not remove_folder(review_dir(review.project_id, review.id)):
            log.warning("source_match_review_files_left", review_id=str(review_id))
            return False
        review.files_deleted_at = func.now()
        session.commit()
    return True


def _delete_expired_files(now: datetime) -> int:
    expired = SourceMatchReview.expires_at <= now
    with sync_session_scope() as session:
        ids = list(
            session.scalars(
                select(SourceMatchReview.id).where(
                    SourceMatchReview.files_deleted_at.is_(None), expired, _not_in_use()
                )
            )
        )
    return sum(_delete_files(review_id, expired) for review_id in ids)


def _delete_over_limit(_now: datetime) -> int:
    with sync_session_scope() as session:
        total = int(
            session.scalar(
                select(func.coalesce(func.sum(SourceMatchReview.total_bytes), 0)).where(
                    SourceMatchReview.files_deleted_at.is_(None)
                )
            )
            or 0
        )
        if total <= MAX_TOTAL_BYTES:
            return 0
        rows = session.execute(
            select(
                SourceMatchReview.id,
                SourceMatchReview.ref,
                SourceMatchReview.origin,
                SourceMatchReview.expires_at,
                SourceMatchReview.total_bytes,
                Project.default_branch,
                last_fetched_branch(Project.id).label("fetched_branch"),
            )
            .join(Project, Project.id == SourceMatchReview.project_id)
            .where(SourceMatchReview.files_deleted_at.is_(None), _not_in_use())
            .order_by(
                SourceMatchReview.expires_at.is_(None),
                SourceMatchReview.created_at,
                SourceMatchReview.id,
            )
        ).all()
    deleted = 0
    for row in rows:
        if total <= MAX_TOTAL_BYTES:
            break
        latest = row.expires_at is None
        name = default_branch_name(row.default_branch, row.fetched_branch)
        if latest and on_default_branch(row.origin, row.ref, name):
            continue
        # A review that became the latest since the read is not a replaced one.
        same = SourceMatchReview.expires_at.is_not_distinct_from(row.expires_at)
        if _delete_files(row.id, same):
            deleted += 1
            total -= row.total_bytes
    if total > MAX_TOTAL_BYTES:
        log.warning(
            "source_match_reviews_over_limit", total_bytes=total, limit_bytes=MAX_TOTAL_BYTES
        )
    return deleted


def _delete_evidence_of_gone_refs(_now: datetime) -> int:
    # The three ways a scan has the key's ref (services.source_match.evidence_key),
    # of any origin.
    asked = func.btrim(Scan.scan_metadata["ref"].astext, REF_WHITESPACE)
    no_scan_left = ~exists().where(
        Scan.project_id == SourceMatchEvidence.project_id,
        or_(
            Scan.ref.is_not_distinct_from(SourceMatchEvidence.ref),
            Scan.fetched_branch == SourceMatchEvidence.ref,
            and_(
                Scan.ref.is_(None),
                or_(
                    asked == SourceMatchEvidence.ref,
                    asked == literal("refs/heads/") + SourceMatchEvidence.ref,
                ),
            ),
        ),
    )
    with sync_session_scope() as session:
        rows = session.execute(
            select(
                SourceMatchEvidence.id,
                SourceMatchEvidence.ref,
                SourceMatchEvidence.origin,
                Project.default_branch,
            )
            .join(Project, Project.id == SourceMatchEvidence.project_id)
            .where(no_scan_left)
        ).all()
        # The branch a scan got last is not asked for: that scan is left.
        gone = [
            row.id
            for row in rows
            if not on_default_branch(
                row.origin, row.ref, default_branch_name(row.default_branch, None)
            )
        ]
        if not gone:
            return 0
        deleted = session.execute(
            delete(SourceMatchEvidence)
            .where(SourceMatchEvidence.id.in_(gone), no_scan_left)
            .returning(SourceMatchEvidence.id)
            .execution_options(synchronize_session=False)
        ).all()
        session.commit()
    return len(deleted)


def _uuid(name: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(name)
    except ValueError:
        return None


def _delete_unrecorded_folders(_now: datetime) -> int:
    """Copies that never finished, folders whose row was rolled back or went
    with its project, and files left behind by a row that says they are gone."""
    root = reviews_root()
    if root.is_symlink() or not root.is_dir():
        return 0
    # The age of a folder is the file system's, whatever time the caller has.
    before = time.time() - UNRECORDED_MIN_AGE.total_seconds()
    deleted = 0
    for project_dir in list(root.iterdir()):
        if _uuid(project_dir.name) is None:
            continue
        try:
            deleted += _delete_unrecorded_of(project_dir, before)
        except OSError as exc:
            # The next project still gets its turn, and this one the next run.
            log.warning(
                "source_match_folder_skipped",
                project_id=project_dir.name,
                error=type(exc).__name__,
            )
    return deleted


def _delete_unrecorded_of(project_dir: Path, before: float) -> int:
    if project_dir.is_symlink() or not project_dir.is_dir():
        return 0
    old = [path for path in project_dir.iterdir() if _is_older(path, before)]
    reviews = {found: path for path in old if (found := _uuid(path.name)) is not None}
    recorded: set[uuid.UUID] = set()
    if reviews:
        with sync_session_scope() as session:
            recorded = set(
                session.scalars(
                    select(SourceMatchReview.id).where(
                        SourceMatchReview.id.in_(reviews),
                        SourceMatchReview.files_deleted_at.is_(None),
                    )
                )
            )
    leftovers: list[Path] = [p for p in old if p.name.startswith(TEMP_PREFIX)]
    leftovers += [path for found, path in reviews.items() if found not in recorded]
    deleted = 0
    for path in leftovers:
        if remove_folder(path):
            deleted += 1
        else:
            log.warning("source_match_folder_left", folder=path.name)
    try:
        project_dir.rmdir()
    except OSError:
        pass  # not empty
    return deleted


def _is_older(path: Path, before: float) -> bool:
    try:
        return path.lstat().st_mtime < before
    except OSError:
        return False  # renamed or gone since the listing


__all__ = ["MAX_TOTAL_BYTES", "UNRECORDED_MIN_AGE", "held_for_approval", "sweep"]
