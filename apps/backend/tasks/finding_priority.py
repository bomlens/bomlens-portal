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
Both return at once while ``PRIORITY_STORAGE_ENABLED`` is off, before they
read anything; the beat entry stays registered so turning the setting on
needs no restart of the beat.

A run works in chunks. It starts no pair after :func:`chunk_seconds` and
sends itself again with a cursor (the last pair it reached, in
:func:`services.finding_priority_store.pair_order`), so a large install is
covered across several runs instead of being cut off by the Celery soft
time limit with the same tail skipped every day, and an upload waiting on
the same one-at-a-time queue runs between two chunks.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import structlog

from core.config import default_task_soft_time_limit_seconds, priority_storage_enabled
from core.db import sync_session_scope
from services.finding_priority_store import pair_order, pairs_to_recompute, recompute_pairs
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.finding_priority")

RECOMPUTE_TASK_NAME = "trustedoss.finding_priority_recompute"
BACKFILL_TASK_NAME = "trustedoss.finding_priority_backfill"


#: The longest one chunk starts pairs for. Short enough that an upload on
#: the same queue waits at most about a minute behind a backfill, and well
#: inside the default soft time limit (40 minutes); a smaller configured
#: limit wins (:func:`chunk_seconds`).
CHUNK_SECONDS = 60


def chunk_seconds() -> float:
    """Seconds a chunk may start pairs for: :data:`CHUNK_SECONDS`, or half
    the configured soft time limit when that is smaller, so the last pair
    a chunk starts ends before the limit."""
    return float(min(CHUNK_SECONDS, default_task_soft_time_limit_seconds() / 2))


def run_recompute(
    *,
    project_ids: list[str] | None,
    check_types: list[str] | None,
    naming_a_vulnerability: bool,
    cause: str,
    after: list[str] | None = None,
    task_name: str = "",
) -> dict[str, Any]:
    """One chunk. ``after`` is the cursor, ``[project_id, check_type]`` of
    the last pair an earlier chunk reached; this chunk starts after it. A
    chunk whose time runs out sends ``task_name`` again with the new cursor
    (none when ``task_name`` is empty, as in a direct call)."""
    if not priority_storage_enabled():
        return {"enabled": False}
    started = time.monotonic()
    with sync_session_scope() as session:
        pairs = pairs_to_recompute(
            session,
            project_ids=[uuid.UUID(p) for p in project_ids] if project_ids is not None else None,
            check_types=check_types,
            naming_a_vulnerability=naming_a_vulnerability,
        )
        session.rollback()
    if after is not None:
        cursor = (after[0], after[1])
        pairs = [pair for pair in pairs if pair_order(pair) > cursor]
    summary = recompute_pairs(pairs, cause=cause, deadline=started + chunk_seconds())
    result: dict[str, Any] = {"enabled": True, **summary.as_dict(), "continued": False}
    if summary.remaining and task_name:
        # The last pair this chunk ran; recompute_pairs always runs one.
        last = pairs[pairs.index(summary.remaining[0]) - 1]
        _send(
            task_name,
            project_ids=project_ids,
            check_types=check_types,
            naming_a_vulnerability=naming_a_vulnerability,
            cause=cause,
            after=[str(last[0]), last[1]],
        )
        result["continued"] = True
    log.info("finding_priority.chunk_done", cause=cause, **result)
    return result


def _send(task_name: str, **kwargs: Any) -> None:
    celery_app.send_task(task_name, kwargs=kwargs)


@celery_app.task(name=RECOMPUTE_TASK_NAME)  # type: ignore[misc]
def finding_priority_recompute_task(
    project_ids: list[str] | None = None,
    check_types: list[str] | None = None,
    naming_a_vulnerability: bool = False,
    cause: str = "unspecified",
    after: list[str] | None = None,
) -> dict[str, Any]:
    return run_recompute(
        project_ids=project_ids,
        check_types=check_types,
        naming_a_vulnerability=naming_a_vulnerability,
        cause=cause,
        after=after,
        task_name=RECOMPUTE_TASK_NAME,
    )


@celery_app.task(name=BACKFILL_TASK_NAME)  # type: ignore[misc]
def finding_priority_backfill_task(
    project_ids: list[str] | None = None,
    check_types: list[str] | None = None,
    naming_a_vulnerability: bool = False,
    cause: str = "daily_backfill",
    after: list[str] | None = None,
) -> dict[str, Any]:
    return run_recompute(
        project_ids=project_ids,
        check_types=check_types,
        naming_a_vulnerability=naming_a_vulnerability,
        cause=cause,
        after=after,
        task_name=BACKFILL_TASK_NAME,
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
    "CHUNK_SECONDS",
    "RECOMPUTE_TASK_NAME",
    "chunk_seconds",
    "enqueue_recompute",
    "finding_priority_backfill_task",
    "finding_priority_recompute_task",
    "run_recompute",
]
