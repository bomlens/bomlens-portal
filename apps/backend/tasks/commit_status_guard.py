# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Pending statuses and forgery detection tasks (stage 4, unit 4-14, G5-5).

``trustedoss.commit_status_pending``, sent by a webhook
    Posts one owed pending (``services.commit_status_guard.post_pending``).
    A row it cannot post now (busy, host down) stays for the beat.

``trustedoss.commit_status_guard``, every five minutes
    Posts the pendings still owed, then reads who wrote the statuses under
    the portal's names (``run_guard``). Its name is
    ``core.config.COMMIT_STATUS_GUARD_TASK``: while the beat schedule lacks
    it, both 4-14 switches are treated as off.

Both return at once while their switches are off. Each run builds an async
engine for its own event loop and disposes of it at the end.

CLAUDE.md compliance:
  - Core rule #3: host calls run in Celery, never on the request path.
  - Core rule #11: settings are read at call time.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import structlog

from core.config import (
    COMMIT_STATUS_GUARD_TASK,
    COMMIT_STATUS_PENDING_TASK,
    commit_status_forgery_check_enabled,
    commit_status_pending_enabled,
)
from core.db import build_engine
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.commit_status_guard import GuardSummary, PendingResult, post_pending, run_guard
from services.gate_verdict_posting import VerdictBusy
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.commit_status_guard")


async def _post(pending_id: uuid.UUID) -> PendingResult:
    engine = build_engine()
    try:
        return await post_pending(engine, pending_id)
    finally:
        await engine.dispose()


async def _guard() -> GuardSummary:
    engine = build_engine()
    try:
        return await run_guard(engine)
    finally:
        await engine.dispose()


@celery_app.task(name=COMMIT_STATUS_PENDING_TASK)  # type: ignore[misc]
def commit_status_pending_task(pending_id: str) -> dict[str, Any]:
    """Post one owed pending; a busy head leaves it for the beat."""
    if not commit_status_pending_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    try:
        result = asyncio.run(_post(uuid.UUID(pending_id)))
    except VerdictBusy:
        return {"enabled": True, "outcome": "busy"}
    return {"enabled": True, "outcome": result.outcome, "reason": result.reason}


@celery_app.task(name=COMMIT_STATUS_GUARD_TASK)  # type: ignore[misc]
def commit_status_guard_task() -> dict[str, Any]:
    """Owed pendings, then authorship."""
    if not commit_status_pending_enabled() and not commit_status_forgery_check_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    summary = asyncio.run(_guard())
    result: dict[str, Any] = {"enabled": True, **summary.as_dict()}
    log.info("commit_status_guard.run_done", **result)
    return result


__all__ = ["commit_status_guard_task", "commit_status_pending_task"]
