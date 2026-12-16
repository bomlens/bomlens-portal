# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.sca_verdict_consistency``: the daily consistency check of the
SCA verdict layers (stage 2b, unit 2b-10d, plan 4.3).

Counts, per project and package gate, the states that say the cutover, the
reverse sync or live judgment did not keep the verdict in one place
(:mod:`services.sca_verdict_consistency`), keeps the result in Redis for the
admin status and the ``bomlens_portal_sca_verdict_consistency_defects``
metric, and logs at ERROR when any count is not zero. It writes nothing to
the database and repairs nothing: a defect is for a person to look at.

Not on the beat schedule yet: the cutover itself has no beat until unit
2b-12 connects it (flag off by default), and this check is connected with it
(the stage 2b plan, 2b-12). Until then it runs from a shell, read-only:

    docker-compose exec worker celery -A tasks.celery_app call trustedoss.sca_verdict_consistency

or ``python -m scripts.sca_verdict_reverse_sync --check`` for the counts of
chosen projects without storing them.
"""

from __future__ import annotations

from typing import Any

import structlog

from core.db import sync_session_scope
from services.sca_verdict_consistency import check_consistency, describe, store_report
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.sca_verdict_consistency")

TASK_NAME = "trustedoss.sca_verdict_consistency"


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def sca_verdict_consistency_task() -> dict[str, Any]:
    with sync_session_scope() as session:
        report = check_consistency(session)
        # A read-only check: nothing to commit.
        session.rollback()
    store_report(report)
    summary = dict(describe(report))
    if report.clean:
        log.info("sca_verdict_consistency.clean", **summary)
    else:
        log.error("sca_verdict_consistency.defects", **summary)
    return summary


__all__ = ["TASK_NAME", "sca_verdict_consistency_task"]
