# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.change_request_expiry``: hourly Celery beat (stage 4, unit 4-03).

Closes pending policy change requests whose expiry has come
(:func:`services.change_request_service.expire_one`) and tells each requester.
Does nothing while ``CHANGE_REQUESTS_ENABLED`` is off.

One transaction per request, committed before its notification: a failed
notification never costs the expiry. A failing request does not stop the
others; the task then ends as failed and the next hour tries it again.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog

from core.config import change_requests_enabled
from core.db import sync_session_scope
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.change_request_service import due_request_ids, expire_one, notify_sync
from services.task_run_errors import TaskPartsFailed
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.change_request_expiry")

TASK_NAME = "trustedoss.change_request_expiry"


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def change_request_expiry_task() -> dict[str, Any]:
    if not change_requests_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        due = due_request_ids(session, now)
        session.rollback()
    summary: dict[str, Any] = {"enabled": True, "expired": 0, "failed": 0}
    for request_id in due:
        try:
            with sync_session_scope() as session:
                outcome = expire_one(session, request_id, now)
                session.commit()
                if outcome is not None:
                    summary["expired"] += 1
                    notify_sync(session, outcome)
        except Exception as exc:  # noqa: BLE001 - one request must not stop the rest
            summary["failed"] += 1
            log.error(
                "change_request.expiry.failed",
                change_request_id=str(request_id),
                error_type=type(exc).__name__,
            )
    log.info("change_request.expiry.done", **summary)
    if summary["failed"]:
        raise TaskPartsFailed(f"change request expiry failed for {summary['failed']} requests")
    return summary


__all__ = ["TASK_NAME", "change_request_expiry_task"]
