# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.sca_identity_link``: link one scan's findings later (stage 2b-02).

A scan save links its snapshot rows to their finding identities in the same
transaction (:mod:`services.sca_identity_link`). When the pair's judgment lock
is not free in time and the pair is not cut over, the save commits without
the link and sends this task after the commit. It runs the same link on its
own transaction and, while the lock is still busy, retries with a backoff.
The work is idempotent: rows already linked to the right identity are left
alone, so a duplicate delivery or a link the next save made first is harmless.

After the last retry the rows stay unlinked and the scan is reported in the
log; unit 2b-03's backfill links whatever is left. Not a beat entry.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from core.db import sync_session_scope
from services.sca_identity_link import (
    ScanIdentityLinkBusy,
    acquire_pair_lock,
    link_scan_findings,
    store_priorities,
)
from services.sca_portal_judgment import judge_scan_safely
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.sca_identity_link")

TASK_NAME = "trustedoss.sca_identity_link"

# Internal bounds, not operator settings (a decorator's retry options are read
# once at import). The first attempt waits a little so the save that sent it
# has let go of the lock; then 30, 60, 120 s and so on with jitter, capped at
# ten minutes, eight retries in all (about an hour).
FIRST_COUNTDOWN_SECONDS = 15
RETRY_BACKOFF_BASE_SECONDS = 30
_RETRY_BACKOFF_MAX_SECONDS = 600
MAX_RETRIES = 8
#: How long one attempt waits for the pair's judgment lock. Short: the wait is
#: the backoff's job, not a worker's.
LOCK_TIMEOUT_SECONDS = 2


def run_link(scan_id: uuid.UUID) -> dict[str, Any]:
    """One attempt. Raises :class:`ScanIdentityLinkBusy` when the lock is busy.

    Under the same lock, a succeeded scan of a pair the portal judges is then
    judged (unit 2b-09a): its save could not link it, or its success could not
    get the lock in time."""
    with sync_session_scope() as session:
        lock = acquire_pair_lock(
            session, scan_id, defer_on_busy=False, timeout_seconds=LOCK_TIMEOUT_SECONDS
        )
        result = link_scan_findings(session, scan_uuid=scan_id, lock=lock, priorities=False)
        summary = result.as_log()
        if lock is not None:
            judged = judge_scan_safely(session, scan_id, trigger="link_task")
            summary["judgment"] = judged.reason or judged.status if judged else "failed"
            if result.status == "linked":
                # Last: the judgment writes finding rows.
                store_priorities(session, lock.project_id, lock.check_type)
        session.commit()
    return summary


@celery_app.task(  # type: ignore[misc]
    name=TASK_NAME,
    bind=True,
    autoretry_for=(ScanIdentityLinkBusy,),
    retry_backoff=RETRY_BACKOFF_BASE_SECONDS,
    retry_backoff_max=_RETRY_BACKOFF_MAX_SECONDS,
    retry_jitter=True,
    max_retries=MAX_RETRIES,
)
def sca_identity_link_task(self: Any, scan_id: str) -> dict[str, Any]:
    try:
        summary = run_link(uuid.UUID(scan_id))
    except ScanIdentityLinkBusy:
        if self.request.retries >= MAX_RETRIES:
            log.warning("sca_identity_link.gave_up", scan_id=scan_id, retries=MAX_RETRIES)
        raise
    log.info("sca_identity_link.done", scan_id=scan_id, **summary)
    return summary


def enqueue_link(scan_id: uuid.UUID) -> None:
    sca_identity_link_task.apply_async(args=[str(scan_id)], countdown=FIRST_COUNTDOWN_SECONDS)


__all__ = [
    "FIRST_COUNTDOWN_SECONDS",
    "LOCK_TIMEOUT_SECONDS",
    "MAX_RETRIES",
    "TASK_NAME",
    "enqueue_link",
    "run_link",
    "sca_identity_link_task",
]
