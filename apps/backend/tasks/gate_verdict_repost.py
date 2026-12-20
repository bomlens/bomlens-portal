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
from typing import Any

import structlog

from core.config import GATE_VERDICT_REPOST_TASK, gate_verdicts_enabled
from core.db import build_engine
from services.gate_verdict_reevaluation import (
    HeadKey,
    RunSummary,
    reevaluate_projects,
    run_repost_sweep,
)
from services.gate_verdict_triggers import REEVALUATE_TASK
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.gate_verdict_repost")


async def _sweep() -> RunSummary:
    engine = build_engine()
    try:
        return await run_repost_sweep(engine)
    finally:
        await engine.dispose()


async def _reevaluate(project_ids: list[uuid.UUID] | None, after: HeadKey | None) -> RunSummary:
    engine = build_engine()
    try:
        return await reevaluate_projects(engine, project_ids, after=after)
    finally:
        await engine.dispose()


@celery_app.task(name=GATE_VERDICT_REPOST_TASK)  # type: ignore[misc]
def gate_verdict_repost_task() -> dict[str, Any]:
    """Reposts that are due, then the safety net batch."""
    if not gate_verdicts_enabled():
        return {"enabled": False}
    summary = asyncio.run(_sweep())
    result: dict[str, Any] = {"enabled": True, **summary.as_dict()}
    log.info("gate_verdict.repost_run_done", **result)
    return result


@celery_app.task(name=REEVALUATE_TASK)  # type: ignore[misc]
def gate_verdict_reevaluate_task(
    project_ids: list[str] | None = None,
    cause: str = "unspecified",
    after: list[str] | None = None,
) -> dict[str, Any]:
    """One chunk of a trigger's re-evaluation; sends the next chunk."""
    if not gate_verdicts_enabled():
        return {"enabled": False}
    ids = [uuid.UUID(p) for p in project_ids] if project_ids is not None else None
    cursor = HeadKey.from_list(after) if after is not None else None
    summary = asyncio.run(_reevaluate(ids, cursor))
    result: dict[str, Any] = {"enabled": True, **summary.as_dict(), "continued": False}
    if summary.remaining and summary.last is not None:
        # The next chunk starts after the last head this one started.
        celery_app.send_task(
            REEVALUATE_TASK,
            kwargs={"project_ids": project_ids, "cause": cause, "after": summary.last.as_list()},
        )
        result["continued"] = True
    log.info("gate_verdict.reevaluate_run_done", cause=cause, **result)
    return result


__all__ = ["gate_verdict_reevaluate_task", "gate_verdict_repost_task"]
