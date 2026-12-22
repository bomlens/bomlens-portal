# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding episode seeding and retention, two Celery Beat tasks (stage 5,
unit 5-01a, D5-7).

* ``trustedoss.finding_episode_seed`` (hourly at :50): opens a ``seeded``
  episode for each open finding that has no open episode
  (:func:`services.finding_episodes.seed_open_findings`). The first run after
  ``FINDING_HISTORY_ENABLED`` is turned on does the real work: every finding
  open at that moment. Later runs catch up with what changed while the
  switch was off (it was turned off and on again, a project was restored):
  an open episode whose finding is no longer open or gone closes
  ``closed_unrecorded``, and a finding that opened meanwhile gets an episode
  (a reversal when its last close was a person's or a switch's). A run with
  nothing to do stops after one query of two ``EXISTS``. Idempotent; an operator may also send
  it by hand. Does nothing while the switch is off.
* ``trustedoss.finding_episode_retention`` (daily at 04:35 UTC): removes
  episodes past ``FINDING_HISTORY_RETENTION_DAYS``
  (:func:`services.finding_episodes.prune_episodes`), and before them the
  deadline outcomes decided before the same retention (unit 5-01b,
  :func:`services.finding_deadlines.prune_outcomes`). Runs whatever the
  switch says, so rows written while it was on still age out after it is
  turned off; with no rows it deletes nothing. A group delete marks rows the
  same way (decision G of the 5-01a review, as 5-02).

CLAUDE.md compliance:
  - Core rule #3: runs in Celery, never on the request path.
  - Core rule #11: the settings are read at call time.
  - §5: structlog JSON, one event per batch.
  - §6: the seeding is the data step of 0141, a separate idempotent task.
"""

from __future__ import annotations

from typing import Any

import structlog

from core.config import finding_history_enabled, finding_history_retention_days
from core.db import sync_session_scope
from services.finding_deadlines import prune_outcomes
from services.finding_episodes import prune_episodes, seed_open_findings
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.finding_episodes")

SEED_TASK = "trustedoss.finding_episode_seed"
RETENTION_TASK = "trustedoss.finding_episode_retention"


@celery_app.task(name=SEED_TASK)  # type: ignore[misc]
def finding_episode_seed_task() -> dict[str, Any]:
    """Seed the open findings that have no open episode. Safe to re-run."""
    structlog.contextvars.bind_contextvars(task_name="finding_episode_seed")
    try:
        if not finding_history_enabled():
            log.info("finding_episode_seed_skipped", reason="finding_history_disabled")
            return {"status": "skipped", "seeded": 0}
        with sync_session_scope() as session:
            summary = seed_open_findings(session)
    finally:
        structlog.contextvars.unbind_contextvars("task_name")
    log.info("finding_episode_seed_done", **summary.as_dict())
    return {"status": "ran", **summary.as_dict()}


@celery_app.task(name=RETENTION_TASK)  # type: ignore[misc]
def finding_episode_retention_task() -> dict[str, Any]:
    """Remove old finding episodes. Idempotent, safe to re-run."""
    structlog.contextvars.bind_contextvars(task_name="finding_episode_retention")
    days = finding_history_retention_days()
    try:
        with sync_session_scope() as session:
            # The outcomes first, by their own day; an episode removed after
            # them takes any younger row with it (ON DELETE CASCADE).
            outcomes = prune_outcomes(session, retention_days=days)
            deleted = prune_episodes(session, retention_days=days)
    finally:
        structlog.contextvars.unbind_contextvars("task_name")
    log.info(
        "finding_episode_retention_done",
        deleted=deleted,
        outcomes_deleted=outcomes,
        retention_days=days,
    )
    return {
        "status": "ran",
        "deleted": deleted,
        "outcomes_deleted": outcomes,
        "retention_days": days,
    }


__all__ = [
    "RETENTION_TASK",
    "SEED_TASK",
    "finding_episode_retention_task",
    "finding_episode_seed_task",
]
