# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deployment record retention, a Celery Beat task that runs daily (stage
3, unit 3-14).

Removes replaced ``deployment_records`` rows older than
``AUDIT_LOG_RETENTION_DAYS`` (``services.deployment_record_retention.
prune_old_records``); ``0`` keeps every row. A current record is never
removed here. Each removed row gets a system-actor audit row, and the insert
that created it is already in the audit log. Runs whatever
``DEPLOYMENT_RECORDS_ENABLED`` says: with the switch off nothing writes the
table, and history written while it was on still ages out.

CLAUDE.md compliance:
  - Core rule #3: runs in Celery, never on the request path.
  - Core rule #11: the setting is read at call time.
  - §5: structlog JSON, one event per batch.
"""

from __future__ import annotations

from typing import Any

import structlog

from core.config import audit_log_retention_days
from core.db import sync_session_scope
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.deployment_record_retention import prune_old_records
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.deployment_record_retention")


@celery_app.task(name="trustedoss.deployment_record_retention")  # type: ignore[misc]
def deployment_record_retention_task() -> dict[str, Any]:
    """Remove old replaced deployment records. Idempotent, safe to re-run."""
    structlog.contextvars.bind_contextvars(task_name="deployment_record_retention")
    days = audit_log_retention_days()
    try:
        if days == 0:
            log.info("deployment_record_retention_skipped", reason="retention_days_zero")
            return {
                "status": "skipped",
                "skipped_reason": SYNC_SKIPPED_DISABLED,
                "deleted": 0,
                "retention_days": 0,
            }
        with sync_session_scope() as session:
            deleted = prune_old_records(session, retention_days=days)
    finally:
        structlog.contextvars.unbind_contextvars("task_name")
    log.info("deployment_record_retention_done", deleted=deleted, retention_days=days)
    return {"status": "ran", "deleted": deleted, "retention_days": days}


__all__ = ["deployment_record_retention_task"]
