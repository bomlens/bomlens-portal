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

Daily at 03:25 UTC (unit 2b-12), whether or not the cutover beat is on: a
pair can be cut over from the script, and a pair not cut over is checked
too. When any count is not zero, every active super admin gets one in-app
notification (:data:`MESSAGE_KEY`) with the number of defects and of pairs,
each day the check finds some; a clean check sends nothing. The
notification is queued before the result is stored, so a Redis that refuses
the result still leaves the admins told (the broker permitting).

From a shell, read-only:

    docker-compose exec worker celery -A tasks.celery_app call trustedoss.sca_verdict_consistency

or ``python -m scripts.sca_verdict_reverse_sync --check`` for the counts of
chosen projects without storing them.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

import structlog
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import User
from services.sca_verdict_consistency import (
    ConsistencyReport,
    check_consistency,
    describe,
    store_report,
)
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.sca_verdict_consistency")

TASK_NAME = "trustedoss.sca_verdict_consistency"

#: The notification of a check that found defects: an existing kind (no
#: enum change), its own message (``notifications:message.<key>``).
NOTIFICATION_KIND: Final = "security_check"
MESSAGE_KEY: Final = "sca_verdict_consistency_defects"
#: Where the notification opens: the admin health page, which links the
#: admin status (``GET /v1/admin/sca-verdict-cutover``, ``consistency``).
NOTIFICATION_LINK: Final = "/admin/health"


def message_text(defect_count: int, pair_count: int) -> tuple[str, str]:
    """The stored English title and body (the catalog's English, filled in)."""
    return (
        "Vulnerability verdict check found defects",
        f"The daily consistency check of the vulnerability verdicts found {defect_count} "
        f"defects in {pair_count} projects and gates. The admin status lists them by project.",
    )


def _active_super_admin_ids(session: Session) -> list[uuid.UUID]:
    return list(
        session.execute(
            select(User.id).where(User.is_active.is_(True), User.is_superuser.is_(True))
        ).scalars()
    )


def _notify_admins(report: ConsistencyReport, recipients: list[uuid.UUID]) -> int:
    """One in-app notification per super admin; the number queued. A broker
    failure costs that notification, not the check (logged)."""
    from tasks.notify import send_notification_task

    defect_count = sum(report.kind_totals().values())
    pair_count = len(report.pairs)
    title, body = message_text(defect_count, pair_count)
    params = {"defect_count": defect_count, "pair_count": pair_count}
    queued = 0
    for user_id in recipients:
        try:
            send_notification_task.delay(
                NOTIFICATION_KIND,
                {"checked_at": report.checked_at.isoformat(), **params},
                [],  # channels: in-app only
                [],
                user_id=str(user_id),
                in_app_title=title,
                in_app_body=body,
                in_app_link=NOTIFICATION_LINK,
                in_app_message_key=MESSAGE_KEY,
                in_app_params=params,
            )
            queued += 1
        except Exception as exc:  # noqa: BLE001 - tomorrow's check asks again
            log.warning("sca_verdict_consistency.notify_failed", error_type=type(exc).__name__)
    return queued


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def sca_verdict_consistency_task() -> dict[str, Any]:
    with sync_session_scope() as session:
        report = check_consistency(session)
        recipients = [] if report.clean else _active_super_admin_ids(session)
        # A read-only check: nothing to commit.
        session.rollback()
    summary: dict[str, Any] = dict(describe(report))
    summary["notifications_queued"] = _notify_admins(report, recipients) if recipients else 0
    store_report(report)
    if report.clean:
        log.info("sca_verdict_consistency.clean", **summary)
    else:
        log.error("sca_verdict_consistency.defects", **summary)
    return summary


__all__ = [
    "MESSAGE_KEY",
    "NOTIFICATION_KIND",
    "NOTIFICATION_LINK",
    "TASK_NAME",
    "message_text",
    "sca_verdict_consistency_task",
]
