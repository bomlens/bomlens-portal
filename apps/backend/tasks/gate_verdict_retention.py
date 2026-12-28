# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stored gate verdict retention, a Celery Beat task that runs daily (stage
4, unit 4-10, D4-13).

Removes non-head ``gate_verdicts`` rows older than ``AUDIT_LOG_RETENTION_DAYS``
(``services.gate_verdict_retention.prune_old_verdicts``); ``0`` keeps every
row. Head rows are never removed here. Each removed row gets a system-actor
audit row, and the insert that created it is already in the audit log.

The evidence side (scans and security check runs a head verdict stands on) is
handled inside the scan and security check retention sweeps.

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
from services.gate_verdict_retention import prune_old_verdicts
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.gate_verdict_retention")


@celery_app.task(name="trustedoss.gate_verdict_retention")  # type: ignore[misc]
def gate_verdict_retention_task() -> dict[str, Any]:
    """Remove old non-head gate verdicts. Idempotent, safe to re-run."""
    structlog.contextvars.bind_contextvars(task_name="gate_verdict_retention")
    days = audit_log_retention_days()
    try:
        if days == 0:
            log.info("gate_verdict_retention_skipped", reason="retention_days_zero")
            return {
                "status": "skipped",
                "skipped_reason": SYNC_SKIPPED_DISABLED,
                "deleted": 0,
                "retention_days": 0,
            }
        with sync_session_scope() as session:
            deleted = prune_old_verdicts(session, retention_days=days)
    finally:
        structlog.contextvars.unbind_contextvars("task_name")
    log.info("gate_verdict_retention_done", deleted=deleted, retention_days=days)
    return {"status": "ran", "deleted": deleted, "retention_days": days}


__all__ = ["gate_verdict_retention_task"]
