# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.sca_identity_backfill``: Celery beat (stage 2b, unit 2b-03).

Moves stored package fingerprints to package rule 2 and links the snapshot
rows a save left unlinked (:mod:`services.sca_identity_backfill`). Every
fifteen minutes; once nothing is left a pass is two short SELECTs. A pass
starts no pair or scan after :data:`BUDGET_SECONDS`, and a pair whose
judgment lock is busy waits for the next pass. On the security check queue:
it writes the finding layer under the ingest's judgment lock, and the
one-at-a-time worker of that queue then never waits on itself for it.

The same work runs from a shell with ``python -m scripts.sca_identity_backfill``.
"""

from __future__ import annotations

from typing import Any

import structlog
from celery.exceptions import SoftTimeLimitExceeded

from services.sca_identity_backfill import run_backfill
from services.task_run_errors import TaskPartsFailed
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.sca_identity_backfill")

TASK_NAME = "trustedoss.sca_identity_backfill"

#: Seconds after which a pass starts no new pair or scan (a quarter-hour beat).
BUDGET_SECONDS = 240.0


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def sca_identity_backfill_task() -> dict[str, Any]:
    summary = run_backfill(budget_seconds=BUDGET_SECONDS, reraise=(SoftTimeLimitExceeded,))
    log.info("sca_identity_backfill.done", **summary.as_dict())
    if summary.failed:
        raise TaskPartsFailed(f"identity backfill failed for {summary.failed} pairs or scans")
    return summary.as_dict()


__all__ = ["BUDGET_SECONDS", "TASK_NAME", "sca_identity_backfill_task"]
