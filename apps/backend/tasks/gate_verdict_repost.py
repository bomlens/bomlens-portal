# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Gate verdict repost and re-evaluation tasks (stage 4, unit 4-13, G5-4).

``trustedoss.gate_verdict_repost``, every five minutes
    Posts again the open heads whose post is ``unknown`` or ``failed``
    (``gate_verdict_posting.repost_head``), then re-evaluates the open heads
    whose result was computed longest ago (the safety net). Its name is
    ``core.config.GATE_VERDICT_REPOST_TASK``: while the beat schedule lacks
    it, ``GATE_VERDICTS_ENABLED`` is treated as off.

``trustedoss.gate_verdict_reevaluate``, sent by a trigger
    Re-evaluates the open heads of the projects a change reached
    (``services.gate_verdict_triggers``). A chunk that runs out of time or
    reaches the chunk size sends the task again with a cursor.

Both return at once while ``GATE_VERDICTS_ENABLED`` is off, before they read
anything; the beat entry stays registered. Each run builds an async engine
for its own event loop and disposes of it at the end. Default queue; the
time limits are their own entries in ``task_annotations``.

CLAUDE.md compliance:
  - Core rule #3: runs in Celery, never on the request path.
  - Core rule #11: settings are read at call time.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import GATE_VERDICT_REPOST_TASK, gate_verdicts_enabled
from core.db import build_engine
from models.sync_state import SYNC_SKIPPED_DISABLED
from services.gate_verdict_reevaluation import (
    HeadKey,
    RunSummary,
    projects_in_scope,
    reevaluate_projects,
    run_repost_sweep,
)
from services.gate_verdict_triggers import (
    REEVALUATE_TASK,
    finish_pending,
    record_repost_run,
    take_pending,
)
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.gate_verdict_repost")


async def _sweep() -> RunSummary:
    engine = build_engine()
    try:
        return await run_repost_sweep(engine)
    finally:
        await engine.dispose()


async def _reevaluate(
    project_ids: list[uuid.UUID] | None,
    after: HeadKey | None,
    cause: str = "unspecified",
    group_ids: list[uuid.UUID] | None = None,
    organization_ids: list[uuid.UUID] | None = None,
) -> tuple[RunSummary, list[uuid.UUID] | None]:
    """The chunk's summary and the projects it covered (None: every one)."""
    engine = build_engine()
    try:
        ids = project_ids
        if ids is not None and (group_ids or organization_ids):
            async with AsyncSession(engine) as session:
                ids = await projects_in_scope(
                    session,
                    ids,
                    group_ids=group_ids or (),
                    organization_ids=organization_ids or (),
                )
            if not ids:
                return RunSummary(), ids
        return await reevaluate_projects(engine, ids, after=after, cause=cause), ids
    finally:
        await engine.dispose()


@celery_app.task(name=GATE_VERDICT_REPOST_TASK)  # type: ignore[misc]
def gate_verdict_repost_task() -> dict[str, Any]:
    """Reposts that are due, then the safety net batch. Notes the time it
    finished for the admin health panel."""
    if not gate_verdicts_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    summary = asyncio.run(_sweep())
    record_repost_run(datetime.now(tz=UTC))
    result: dict[str, Any] = {"enabled": True, **summary.as_dict()}
    log.info("gate_verdict.repost_run_done", **result)
    return result


@celery_app.task(name=REEVALUATE_TASK, bind=True)  # type: ignore[misc]
def gate_verdict_reevaluate_task(
    self: Any,
    project_ids: list[str] | None = None,
    cause: str = "unspecified",
    after: list[str] | None = None,
    group_ids: list[str] | None = None,
    organization_ids: list[str] | None = None,
    pending: bool = False,
) -> dict[str, Any]:
    """One chunk of a trigger's re-evaluation; sends the next chunk.

    ``pending``: the task the merged requests scheduled
    (``gate_verdict_triggers._send``); it takes what they reach first.
    Groups and organisations are resolved to their projects once, and a
    next chunk carries the project ids."""
    if not gate_verdicts_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    run_id = str(self.request.id or "local")
    if pending:
        taken = take_pending(run_id)
        if taken is None:
            finish_pending(run_id)
            return {"enabled": True, "pending": "empty"}
        project_ids = taken["project_ids"]
        group_ids = taken["group_ids"]
        organization_ids = taken["organization_ids"]
        cause = taken["cause"]
    ids = [uuid.UUID(p) for p in project_ids] if project_ids is not None else None
    groups = [uuid.UUID(g) for g in group_ids or ()]
    organizations = [uuid.UUID(o) for o in organization_ids or ()]
    cursor = HeadKey.from_list(after) if after is not None else None
    summary, covered = asyncio.run(_reevaluate(ids, cursor, cause, groups, organizations))
    result: dict[str, Any] = {"enabled": True, **summary.as_dict(), "continued": False}
    if summary.remaining and summary.last is not None:
        # The next chunk starts after the last head this one started; the
        # scope is the projects this chunk resolved.
        reached = None if covered is None else [str(p) for p in covered]
        celery_app.send_task(
            REEVALUATE_TASK,
            kwargs={"project_ids": reached, "cause": cause, "after": summary.last.as_list()},
        )
        result["continued"] = True
    if pending:
        # Done (the rest, if any, is in the next chunk's arguments): until
        # now a crash leaves the work in Redis for the redelivered task.
        finish_pending(run_id)
    log.info("gate_verdict.reevaluate_run_done", cause=cause, **result)
    return result


__all__ = ["gate_verdict_reevaluate_task", "gate_verdict_repost_task"]
