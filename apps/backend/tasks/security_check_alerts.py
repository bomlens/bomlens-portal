# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_alerts``: daily Celery beat, default queue.

Reads what is due (:mod:`services.security_check_alerts`) and enqueues one
in-app notification per admin. The one write is the alert time of the open
finding holds of a project and gate (R15), set after its notifications are
queued: a pair whose queueing failed for everyone is asked about again the
next day.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import structlog

from core.db import build_engine, build_session_factory, sync_session_scope
from services.security_check_alerts import (
    FINDINGS_HELD,
    KIND,
    Alert,
    due_alerts,
    mark_holds_alerted,
)
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_check_alerts")

TASK_NAME = "trustedoss.security_check_alerts"


async def _collect(now: datetime) -> list[Alert]:
    # The upload authorization these checks reuse is async. The engine lives
    # and dies with this event loop.
    engine = build_engine()
    try:
        async with build_session_factory(engine)() as session:
            return await due_alerts(session, now)
    finally:
        await engine.dispose()


def _enqueue(alerts: list[Alert]) -> list[Alert]:
    """The alerts that were queued."""
    from tasks.notify import send_notification_task

    enqueued: list[Alert] = []
    for alert in alerts:
        try:
            send_notification_task.delay(
                KIND,
                {"project_id": str(alert.project_id)},
                [],  # channels: in-app only
                [],
                user_id=str(alert.user_id),
                in_app_title=alert.title,
                in_app_body=alert.body,
                in_app_link=f"/projects/{alert.project_id}?tab=devsecops",
                in_app_target_table=alert.target_table,
                in_app_target_id=str(alert.target_id),
                in_app_message_key=alert.message_key,
                in_app_params=alert.params,
            )
            enqueued.append(alert)
        except Exception as exc:  # noqa: BLE001 - the next daily run asks again
            log.warning("security_check.alerts.dispatch_failed", error_type=type(exc).__name__)
    return enqueued


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def security_check_alerts_task() -> dict[str, Any]:
    now = datetime.now(tz=UTC)
    alerts = asyncio.run(_collect(now))
    enqueued = _enqueue(alerts)
    pairs = sorted(
        {
            (a.project_id, str(a.params["check_type"]))
            for a in enqueued
            if a.message_key == FINDINGS_HELD
        }
    )
    marked = 0
    if pairs:
        with sync_session_scope() as session:
            marked = mark_holds_alerted(session, pairs, now)
            session.commit()
    summary = {"due": len(alerts), "enqueued": len(enqueued), "holds_alerted": marked}
    log.info("security_check.alerts.done", **summary)
    return summary


__all__ = ["TASK_NAME", "security_check_alerts_task"]
