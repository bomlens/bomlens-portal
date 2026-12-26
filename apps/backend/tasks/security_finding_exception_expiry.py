# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_finding_exception_expiry``: daily Celery beat (2a-11).

Ends approved finding exceptions whose last day has passed
(:mod:`services.finding_exception_expiry`) and tells the requester, the
approver and the Team Admins. On the security check queue: it writes the
finding layer under the same judgment lock as ingestion, and that queue's
one-at-a-time worker never waits on itself for it. Does nothing while
``SECURITY_FINDING_STATES_ENABLED`` is off.

One transaction per exception, committed before its notifications are queued:
a broker failure costs a notification, never the expiry. A failing exception
does not stop the others; the task then ends as failed and the next day tries
it again.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog

from core.config import security_finding_states_enabled
from core.db import sync_session_scope
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.finding_exception_expiry import Expired, due_exception_ids, expire_one, is_busy
from services.security_check_alerts import EXCEPTION_EXPIRED, KIND
from services.task_run_errors import TaskPartsFailed
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_finding_exception_expiry")

TASK_NAME = "trustedoss.security_finding_exception_expiry"


def _notify(expired: Expired) -> int:
    """Queue one in-app notification per recipient; the number queued."""
    from tasks.notify import send_notification_task

    expires_on = expired.expires_on.isoformat()
    link = (
        f"/projects/{expired.project_id}?tab=devsecops"
        if expired.project_id is not None
        else "/approvals"
    )
    queued = 0
    for user_id in expired.recipients:
        try:
            send_notification_task.delay(
                KIND,
                {"exception_id": str(expired.exception_id)},
                [],  # channels: in-app only
                [],
                user_id=str(user_id),
                in_app_title=f"Finding exception expired: {expired.name}",
                in_app_body=(
                    f"An exception of {expired.name} ended on {expires_on}. The "
                    f"findings it covered ({expired.findings_changed}) read as their own "
                    "status again unless another exception covers them."
                ),
                in_app_link=link,
                in_app_target_table="finding_exceptions",
                in_app_target_id=str(expired.exception_id),
                in_app_message_key=EXCEPTION_EXPIRED,
                in_app_params={
                    "name": expired.name,
                    "expires_on": expires_on,
                    "finding_count": expired.findings_changed,
                },
            )
            queued += 1
        except Exception as exc:  # noqa: BLE001 - the expiry is already committed
            log.warning(
                "security_finding.exception_expiry.dispatch_failed",
                error_type=type(exc).__name__,
            )
    return queued


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def security_finding_exception_expiry_task() -> dict[str, Any]:
    if not security_finding_states_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    now = datetime.now(tz=UTC)
    today = now.date()
    with sync_session_scope() as session:
        due = due_exception_ids(session, today)
        session.rollback()
    summary: dict[str, Any] = {
        "enabled": True,
        "expired": 0,
        "findings_changed": 0,
        "notifications": 0,
        "busy": 0,
        "failed": 0,
    }
    for exception_id in due:
        try:
            with sync_session_scope() as session:
                expired = expire_one(session, exception_id, today=today, now=now)
                session.commit()
        except Exception as exc:  # noqa: BLE001 - one exception must not stop the rest
            if is_busy(exc):
                # An upload or a person holds a pair; the next run takes it.
                summary["busy"] += 1
                log.warning(
                    "security_finding.exception_expiry.busy",
                    exception_id=str(exception_id),
                    error_type=type(exc).__name__,
                )
                continue
            summary["failed"] += 1
            log.error(
                "security_finding.exception_expiry.failed",
                exception_id=str(exception_id),
                error_type=type(exc).__name__,
            )
            continue
        if expired is None:
            continue
        summary["expired"] += 1
        summary["findings_changed"] += expired.findings_changed
        summary["notifications"] += _notify(expired)
    log.info("security_finding.exception_expiry.done", **summary)
    if summary["failed"]:
        raise TaskPartsFailed(f"exception expiry failed for {summary['failed']} exceptions")
    return summary


__all__ = ["TASK_NAME", "security_finding_exception_expiry_task"]
