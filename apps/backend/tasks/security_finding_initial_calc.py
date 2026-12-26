# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_finding_initial_calc``: Celery beat (stage 2a, R1).

The first state calculation of every ``(project_id, check_type)`` pair with
baseline history and no first-calculation flag
(:mod:`services.security_finding_initial_calc`). Every fifteen minutes, so a
pair that failed, or one whose history appeared while the pass ran, is
finished by a later pass; with no waiting pair a pass is one SELECT. A pass
starts no pair after :data:`BUDGET_SECONDS`, so it never holds the
one-at-a-time worker for long; the pairs left wait for the next pass. On the
security check queue: it writes the finding layer under the ingest's judgment
lock, and the one-at-a-time worker of that queue then never waits on itself
for the lock. Does nothing while ``SECURITY_FINDING_STATES_ENABLED`` is off.

The same calculation runs from a shell with
``python -m scripts.security_finding_initial_calc``.
"""

from __future__ import annotations

from typing import Any

import structlog

from services.security_finding_initial_calc import run_initial_calc
from services.task_run_errors import TaskPartsFailed
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_finding_initial_calc")

TASK_NAME = "trustedoss.security_finding_initial_calc"

#: Seconds after which a pass starts no new pair (a quarter-hour beat).
BUDGET_SECONDS = 240.0


@celery_app.task(name=TASK_NAME, bind=True)  # type: ignore[misc]
def security_finding_initial_calc_task(self: Any) -> dict[str, Any]:
    # ``task_id`` and ``task_name`` are bound to the log by the task_prerun
    # handler (tasks.log_context); the id also goes into the audit rows.
    task_id = getattr(self.request, "id", None)
    summary = run_initial_calc(budget_seconds=BUDGET_SECONDS, task_id=task_id).as_dict()
    log.info("security_finding.initial_calc.done", **summary)
    if summary.get("failed_checks"):
        raise TaskPartsFailed(
            f"first state calculation failed for {summary['failed_checks']} checks"
        )
    return summary


__all__ = ["BUDGET_SECONDS", "TASK_NAME", "security_finding_initial_calc_task"]
