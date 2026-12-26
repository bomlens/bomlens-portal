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

``trustedoss.finding_priority_catch_up``, every five minutes
    While ``BLOCK_PRIORITY_ENABLED`` is on, computes the pairs that still owe
    a computation (:func:`services.priority_debt.owed_pairs`), at most
    :data:`CATCH_UP_BATCH` of them and for :func:`chunk_seconds`: a request
    lost with the broker, or one that failed or found the pair busy, would
    otherwise keep a gate waiting until the daily pass. It computes them
    itself and sends nothing, so it never adds a pair to the queue. Each is
    marked as tried first and the one tried longest ago goes first, so a pair
    that fails every time holds up no other.

All on the security check queue, whose one-at-a-time worker writes the
finding layer under the judgment lock and never waits on itself for it.
All return at once while ``PRIORITY_STORAGE_ENABLED`` is off, before they
read anything; the beat entries stay registered so turning the setting on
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
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError

from core.config import (
    block_priority_enabled,
    default_task_soft_time_limit_seconds,
    priority_storage_enabled,
)
from core.db import sync_session_scope
from models.sync_state import SYNC_SKIPPED_DISABLED
from services import priority_debt
from services.finding_priority_store import (
    RecomputeSummary,
    pair_order,
    pairs_to_recompute,
    recompute_pairs,
)
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.finding_priority")

RECOMPUTE_TASK_NAME = "trustedoss.finding_priority_recompute"
BACKFILL_TASK_NAME = "trustedoss.finding_priority_backfill"
CATCH_UP_TASK_NAME = "trustedoss.finding_priority_catch_up"

#: Pairs one catch-up run reads.
CATCH_UP_BATCH = 200
#: How long marking a pair as tried waits for its state row.
_ATTEMPT_LOCK_TIMEOUT_MS = 1000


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
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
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


def run_catch_up() -> dict[str, Any]:
    """One run. What it does not reach in time is first in the next one."""
    if not (priority_storage_enabled() and block_priority_enabled()):
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    deadline = time.monotonic() + chunk_seconds()
    with sync_session_scope() as session:
        pairs = priority_debt.owed_pairs(session, CATCH_UP_BATCH)
        session.rollback()
    total = RecomputeSummary()
    for index, pair in enumerate(pairs):
        if index > 0 and time.monotonic() >= deadline:
            total.remaining = pairs[index:]
            break
        _mark_attempted(*pair)
        done = recompute_pairs([pair], cause="catch_up")
        total.pairs += done.pairs
        total.rows += done.rows
        total.changed += done.changed
        total.skipped += done.skipped
        total.busy += done.busy
        total.failed += done.failed
    if pairs:
        log.info("finding_priority.catch_up_done", **total.as_dict())
    return {"enabled": True, **total.as_dict()}


def _mark_attempted(project_id: uuid.UUID, check_type: str) -> None:
    """In a transaction of its own. Not marked when the row stays locked: the
    pair is tried anyway and keeps its place."""
    try:
        with sync_session_scope() as session:
            session.execute(
                select(func.set_config("lock_timeout", f"{_ATTEMPT_LOCK_TIMEOUT_MS}ms", True))
            )
            priority_debt.attempted(session, project_id, check_type)
            session.commit()
    except DBAPIError as exc:
        log.warning(
            "finding_priority.attempt_not_marked",
            project_id=str(project_id),
            check_type=check_type,
            error_type=type(exc).__name__,
        )


@celery_app.task(name=CATCH_UP_TASK_NAME)  # type: ignore[misc]
def finding_priority_catch_up_task() -> dict[str, Any]:
    return run_catch_up()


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
    "CATCH_UP_BATCH",
    "CATCH_UP_TASK_NAME",
    "CHUNK_SECONDS",
    "RECOMPUTE_TASK_NAME",
    "chunk_seconds",
    "enqueue_recompute",
    "finding_priority_backfill_task",
    "finding_priority_catch_up_task",
    "finding_priority_recompute_task",
    "run_catch_up",
    "run_recompute",
]
