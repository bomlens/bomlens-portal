# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stored finding priority tasks (stage 3, unit 3-06).

``trustedoss.finding_priority_recompute``, sent by a trigger
    Recomputes the pairs a change outside a pair's own write reached: an EPSS
    or KEV refresh, a reachability analysis, a scan deleted by retention, a
    change of a gate's baseline source. Each pair in its own transaction
    under its judgment lock (:func:`services.finding_priority_store.
    recompute_pairs`).

``trustedoss.finding_priority_backfill``, daily at 03:35 UTC
    Recomputes every pair of every live project: the first values after the
    setting is turned on, a project that is live again, a pair a trigger
    found busy, and whatever no trigger announces. Idempotent: a pass over
    unchanged inputs writes nothing.

Both on the security check queue, whose one-at-a-time worker writes the
finding layer under the judgment lock and never waits on itself for it.
Both return at once while ``PRIORITY_STORAGE_ENABLED`` is off.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from core.config import priority_storage_enabled
from core.db import sync_session_scope
from services.finding_priority_store import pairs_to_recompute, recompute_pairs
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.finding_priority")

RECOMPUTE_TASK_NAME = "trustedoss.finding_priority_recompute"
BACKFILL_TASK_NAME = "trustedoss.finding_priority_backfill"


def run_recompute(
    *,
    project_ids: list[str] | None,
    check_types: list[str] | None,
    naming_a_vulnerability: bool,
    cause: str,
) -> dict[str, Any]:
    if not priority_storage_enabled():
        return {"enabled": False}
    with sync_session_scope() as session:
        pairs = pairs_to_recompute(
            session,
            project_ids=[uuid.UUID(p) for p in project_ids] if project_ids is not None else None,
            check_types=check_types,
            naming_a_vulnerability=naming_a_vulnerability,
        )
        session.rollback()
    summary = recompute_pairs(pairs, cause=cause)
    return {"enabled": True, **summary.as_dict()}


@celery_app.task(name=RECOMPUTE_TASK_NAME)  # type: ignore[misc]
def finding_priority_recompute_task(
    project_ids: list[str] | None = None,
    check_types: list[str] | None = None,
    naming_a_vulnerability: bool = False,
    cause: str = "unspecified",
) -> dict[str, Any]:
    return run_recompute(
        project_ids=project_ids,
        check_types=check_types,
        naming_a_vulnerability=naming_a_vulnerability,
        cause=cause,
    )


@celery_app.task(name=BACKFILL_TASK_NAME)  # type: ignore[misc]
def finding_priority_backfill_task() -> dict[str, Any]:
    return run_recompute(
        project_ids=None, check_types=None, naming_a_vulnerability=False, cause="daily_backfill"
    )


def enqueue_recompute(
    *,
    project_ids: list[str] | None,
    check_types: list[str] | None,
    naming_a_vulnerability: bool,
    cause: str,
) -> None:
    finding_priority_recompute_task.apply_async(
        kwargs={
            "project_ids": project_ids,
            "check_types": check_types,
            "naming_a_vulnerability": naming_a_vulnerability,
            "cause": cause,
        }
    )


__all__ = [
    "BACKFILL_TASK_NAME",
    "RECOMPUTE_TASK_NAME",
    "enqueue_recompute",
    "finding_priority_backfill_task",
    "finding_priority_recompute_task",
    "run_recompute",
]
