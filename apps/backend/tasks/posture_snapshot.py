# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Daily posture snapshots, two Celery Beat tasks (stage 5, unit 5-02).

``trustedoss.posture_snapshot``, hourly at :48
    Writes today's row (UTC) for every live project that has no
    ``measured`` row yet (``services.posture_snapshot_service.
    run_snapshot_sweep``). The first run of a day measures every project;
    later runs of the same day measure again only those whose row is
    ``failed`` or missing, so a failure is retried within the day. Returns
    at once while ``POSTURE_SNAPSHOTS_ENABLED`` is off, before it reads
    anything. Builds an async engine for its own event loop and disposes of
    it at the end.

``trustedoss.posture_snapshot_retention``, daily at 04:30 UTC
    Removes rows older than ``POSTURE_SNAPSHOT_RETENTION_DAYS`` (1,095 by
    default, at least 400). Runs whatever the switch says, so rows written
    while it was on still leave on time; with no rows it deletes nothing.

CLAUDE.md compliance:
  - Core rule #3: runs in Celery, never on the request path.
  - Core rule #11: settings are read at call time.
  - §5: structlog JSON, one event per run.
"""

from __future__ import annotations

import asyncio
from typing import Any

import structlog

from core.config import posture_snapshot_retention_days, posture_snapshots_enabled
from core.db import build_engine, sync_session_scope
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.posture_snapshot_service import (
    SweepSummary,
    prune_old_snapshots,
    run_snapshot_sweep,
)
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.posture_snapshot")

POSTURE_SNAPSHOT_TASK = "trustedoss.posture_snapshot"
POSTURE_SNAPSHOT_RETENTION_TASK = "trustedoss.posture_snapshot_retention"


async def _sweep() -> SweepSummary:
    engine = build_engine()
    try:
        return await run_snapshot_sweep(engine)
    finally:
        await engine.dispose()


@celery_app.task(name=POSTURE_SNAPSHOT_TASK)  # type: ignore[misc]
def posture_snapshot_task() -> dict[str, Any]:
    """Today's snapshots that are still owed. Idempotent, safe to re-run."""
    if not posture_snapshots_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    structlog.contextvars.bind_contextvars(task_name="posture_snapshot")
    try:
        summary = asyncio.run(_sweep())
    finally:
        structlog.contextvars.unbind_contextvars("task_name")
    return summary.as_dict()


@celery_app.task(name=POSTURE_SNAPSHOT_RETENTION_TASK)  # type: ignore[misc]
def posture_snapshot_retention_task() -> dict[str, Any]:
    """Remove snapshots past the retention. Idempotent, safe to re-run."""
    structlog.contextvars.bind_contextvars(task_name="posture_snapshot_retention")
    days = posture_snapshot_retention_days()
    try:
        with sync_session_scope() as session:
            deleted = prune_old_snapshots(session, retention_days=days)
    finally:
        structlog.contextvars.unbind_contextvars("task_name")
    log.info("posture_snapshot_retention_done", deleted=deleted, retention_days=days)
    return {"deleted": deleted, "retention_days": days}


__all__ = [
    "POSTURE_SNAPSHOT_RETENTION_TASK",
    "POSTURE_SNAPSHOT_TASK",
    "posture_snapshot_retention_task",
    "posture_snapshot_task",
]
