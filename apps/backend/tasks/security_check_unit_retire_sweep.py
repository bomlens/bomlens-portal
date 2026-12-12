# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_unit_retire_sweep``: daily Celery beat (R2).

Retires verdict units without a baseline run for
``SECURITY_CHECK_TARGET_RETIRE_DAYS`` and holds what only they still show
(:mod:`services.security_check_unit_retirement`). On the security check
queue: it writes the finding layer under the same lock as ingestion, and the
one-at-a-time worker of that queue then never waits on itself for the lock.
Does nothing while ``SECURITY_FINDING_STATES_ENABLED`` is off.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy.exc import SQLAlchemyError

from core.config import security_finding_states_enabled
from core.db import sync_session_scope
from services.security_check_unit_retirement import pairs_with_due_units, retire_due_units
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_check_unit_retire_sweep")

TASK_NAME = "trustedoss.security_check_unit_retire_sweep"


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def security_check_unit_retire_sweep_task() -> dict[str, Any]:
    if not security_finding_states_enabled():
        return {"enabled": False}
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        pairs = pairs_with_due_units(session, now)
        session.rollback()
    summary = {"enabled": True, "units_retired": 0, "findings_held": 0, "failed_checks": 0}
    for project_id, check_type in pairs:
        try:
            with sync_session_scope() as session:
                result = retire_due_units(session, project_id, check_type, now)
                session.commit()
        except SQLAlchemyError as exc:
            # The next daily pass tries again; the others go on.
            summary["failed_checks"] += 1
            log.error(
                "security_check.unit_retire.failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
            )
            continue
        summary["units_retired"] += result.units_retired
        summary["findings_held"] += result.findings_held
    log.info("security_check.unit_retire.done", **summary)
    if summary["failed_checks"]:
        raise RuntimeError(f"unit retirement failed for {summary['failed_checks']} checks")
    return summary


__all__ = ["TASK_NAME", "security_check_unit_retire_sweep_task"]
