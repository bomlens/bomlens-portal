# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The security check findings SLA beats (stage 2a, unit 2a-12).

``trustedoss.security_finding_sla_refresh``, hourly
    Fills and refreshes ``due_on`` and the pause columns of every finding with
    a state (:func:`services.security_finding_sla.refresh_all`, plan R9). The
    writes that change an input already refresh their pair; this pass covers
    what nothing announces: a window changed in the environment, and an
    exception whose last day passed before its expiry sweep ran. Safe to
    rerun: unchanged inputs write nothing.

    With ``FINDING_HISTORY_ENABLED`` on, the pass then writes ``missed`` for
    the open finding episodes whose deadline passed
    (:func:`services.finding_deadlines.judge_deadlines`, unit 5-01b), so the
    judging reads the deadlines this pass refreshed; the pairs it left busy
    or failed are left out, and a later pass that refreshes them judges them.

``trustedoss.security_finding_sla_sweep``, daily at 03:05 UTC
    Refreshes first, then tells the people who can see a project when open
    findings of its baseline gates crossed their deadline since the previous
    successful sweep. One in-app alert per project per person (kind
    ``security_check``, message ``security_finding_sla_breach``), never one
    per finding.

Both on the security check queue: they write the finding layer under the
judgment lock, and that queue's one-at-a-time worker never waits on itself
for it. Both do nothing while ``SECURITY_FINDING_STATES_ENABLED`` is off (R8).

Selection of the sweep
----------------------
A finding is reported when it is open (``new``, ``analyzing``,
``exploitable``, and for a package gate ``suppressed`` while unresolved), its
clock is not paused by an in-force exception, it is not the secondary
source's (R14; in a pair the portal judges, a row only an upload reported),
its project is not archived, and its deadline crossed inside the window.
``due_on`` is the last day, so the deadline crosses at the start of the next
UTC day::

    window_start <= (due_on + 1 day) 00:00 UTC < now

The window is the vulnerability SLA sweep's (:mod:`tasks.vuln_sla_sweep`):
it starts where the previous succeeded run ended, read from ``task_runs``, the
trailing day without one, and reaches back at most seven days. A skipped or
failed run is never an anchor, so the next run covers its span; delivery is
at least once. Neither is a run whose refresh left a check busy or failed, or
that could not queue every notification: its deadlines may be stale or some
people were not told, so the next run covers the same window again.

A package finding the portal's own scan judges (stage 2b-09b) came over from
the SCA sweep (:mod:`tasks.vuln_sla_sweep`) when its pair was cut over, and
the cutover time is the boundary (units plan 4.4). A finding whose SCA
deadline (``services.security_finding_sla.legacy_due``, the SCA sweep's rule
on the identity row) passed before the cutover stays with the SCA sweep and
is never reported here. Every other one is reported here when its deadline
crosses, or at the cutover if it crossed before: it was nobody's to report
until then, so a deadline the SCA rule still had ahead but this one had
already passed is reported once, not lost.

A deadline that is already past when it is first computed (a finding
reopened after a long time, a shorter window set in the environment) crosses
outside every window and shows only in the list's ``sla=overdue`` filter, as
in the SCA sweep.

Recipients are the active people (not service accounts) with a role in the
project's group, directly or, with ``GROUP_CASCADE_ENABLED``, through a group
above it: everyone who can open the findings. Per-person in-app preferences
apply downstream.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import DateTime, and_, case, cast, func, select
from sqlalchemy.orm import Session

from core.config import finding_history_enabled, security_finding_states_enabled
from core.db import sync_session_scope
from models import Membership, Organization, Project, SecurityFinding, Team, User
from models.sync_state import SYNC_SKIPPED_DISABLED, unexpected_reason
from models.task_run import TaskRun
from services import group_inheritance
from services.finding_deadlines import judge_deadlines
from services.group_service import effective_role_at
from services.security_check_alerts import KIND, SLA_BREACH
from services.security_check_baseline_source import (
    portal_judged_row_condition,
    portal_observation_condition,
    row_secondary_condition,
)
from services.security_finding_sla import (
    cutover_at,
    kept_by_sca_sweep,
    open_condition,
    pause_in_force,
    refresh_all,
)
from services.task_run_errors import TaskPartsFailed
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_finding_sla")

REFRESH_TASK_NAME = "trustedoss.security_finding_sla_refresh"
SWEEP_TASK_NAME = "trustedoss.security_finding_sla_sweep"

#: ``detail_code`` of a sweep that covered a window; only those are anchors.
DETAIL_CODE = "security_finding_sla_sweep.complete"

_DEFAULT_WINDOW = timedelta(hours=24)
_MAX_CATCH_UP = timedelta(days=7)

F = SecurityFinding


def window_start(anchor: datetime | None, *, now: datetime) -> datetime:
    """The trailing day without a usable anchor, at most seven days back."""
    if anchor is None or anchor >= now:
        return now - _DEFAULT_WINDOW
    earliest = now - _MAX_CATCH_UP
    if anchor < earliest:
        log.warning(
            "security_finding.sla_sweep.catch_up_clamped",
            anchor=anchor.isoformat(),
            window_start=earliest.isoformat(),
        )
        return earliest
    return anchor


def load_anchor(session: Session) -> datetime | None:
    raw = session.execute(
        select(TaskRun.result["detail_params"]["window_end"].astext)
        .where(
            TaskRun.task_name == SWEEP_TASK_NAME,
            TaskRun.outcome == "succeeded",
            TaskRun.result["detail_code"].astext == DETAIL_CODE,
        )
        .order_by(TaskRun.started_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if raw is None:
        return None
    try:
        parsed = datetime.fromisoformat(str(raw))
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def crossed_counts(
    session: Session, *, start: datetime, now: datetime, today: date
) -> list[tuple[uuid.UUID, str, uuid.UUID, int]]:
    """``(project_id, project_name, group_id, findings)`` per project with a
    deadline that crossed in ``[start, now)``. One grouped statement."""
    crossing = func.timezone("UTC", cast(F.due_on, DateTime) + timedelta(days=1))
    # Stage 2b-09b, plan 4.4: a row the portal's own scan judges came over
    # from the SCA sweep at its pair's cutover. Its deadline is reported here
    # no earlier than the cutover, unless the SCA sweep keeps it.
    handed_over = portal_judged_row_condition()
    reported_at = case((handed_over, func.greatest(crossing, cutover_at())), else_=crossing)
    rows = session.execute(
        select(Project.id, Project.name, Project.team_id, func.count())
        .select_from(F)
        .join(Project, Project.id == F.project_id)
        .join(Team, Team.id == Project.team_id)
        .join(Organization, Organization.id == Team.organization_id)
        .where(
            Project.archived_at.is_(None),
            open_condition(None),
            F.due_on.is_not(None),
            ~pause_in_force(today),
            ~row_secondary_condition(),
            ~portal_observation_condition(),
            ~and_(handed_over, kept_by_sca_sweep(Organization.timezone)),
            reported_at >= start,
            reported_at < now,
        )
        .group_by(Project.id, Project.name, Project.team_id)
        .order_by(Project.id)
    ).all()
    return [(row[0], str(row[1]), row[2], int(row[3])) for row in rows]


def people_with_access(session: Session, group_id: uuid.UUID) -> list[uuid.UUID]:
    """Active people with a role at the group, the nearest membership deciding."""
    path = group_inheritance.ancestors_sync(session, group_id)
    rows = session.execute(
        select(Membership.user_id, Membership.team_id, Membership.role)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.team_id.in_([group_id, *path]),
            User.is_active.is_(True),
            User.is_service_account.is_(False),
        )
    ).all()
    roles: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for user_id, team_id, role in rows:
        roles.setdefault(user_id, {})[team_id] = role
    return sorted(
        (
            user_id
            for user_id, direct in roles.items()
            if effective_role_at(direct, path, group_id) is not None
        ),
        key=str,
    )


def message_text(project_name: str, count: int, since: datetime) -> tuple[str, str]:
    """The stored English, the catalog's English with the params filled in."""
    since_text = since.astimezone(UTC).isoformat()
    return (
        f"Security findings past their deadline: {project_name}",
        f"Open findings of {project_name} that passed their remediation deadline "
        f"since {since_text}: {count}. Fix them, or record an exception or a verdict.",
    )


def _notify(descriptors: list[dict[str, Any]]) -> int:
    from tasks.notify import send_notification_task

    queued = 0
    for d in descriptors:
        try:
            send_notification_task.delay(
                KIND,
                {"project_id": d["project_id"], "project_name": d["project_name"]},
                [],  # channels: in-app only
                [],
                user_id=d["user_id"],
                in_app_title=d["title"],
                in_app_body=d["body"],
                in_app_link=d["link"],
                in_app_target_table="projects",
                in_app_target_id=d["project_id"],
                in_app_message_key=SLA_BREACH,
                in_app_params=d["params"],
            )
            queued += 1
        except Exception as exc:  # noqa: BLE001 - a broker failure costs one alert
            log.warning("security_finding.sla_sweep.dispatch_failed", error_type=type(exc).__name__)
    return queued


def run_sweep(*, now: datetime | None = None) -> dict[str, Any]:
    """Body of the daily task; ``now`` is injectable for tests. Called
    directly, nothing is recorded in ``task_runs`` and the anchor stays."""
    summary: dict[str, Any] = {
        "enabled": security_finding_states_enabled(),
        "window_start": None,
        "window_end": None,
        "projects": 0,
        "findings_crossed": 0,
        "notifications": 0,
    }
    if not summary["enabled"]:
        summary["skipped_reason"] = SYNC_SKIPPED_DISABLED
        return summary
    now = (now or datetime.now(UTC)).astimezone(UTC)
    today = now.date()
    refreshed = refresh_all(today=today, cause="sla_sweep")
    summary["refresh"] = refreshed.as_dict()
    descriptors: list[dict[str, Any]] = []
    with sync_session_scope() as session:
        start = window_start(load_anchor(session), now=now)
        summary["window_start"] = start.isoformat()
        summary["window_end"] = now.isoformat()
        for project_id, name, group_id, count in crossed_counts(
            session, start=start, now=now, today=today
        ):
            summary["projects"] += 1
            summary["findings_crossed"] += count
            title, body = message_text(name, count, start)
            params = {"project_name": name, "count": count, "since": start.isoformat()}
            for user_id in people_with_access(session, group_id):
                descriptors.append(
                    {
                        "project_id": str(project_id),
                        "project_name": name,
                        "user_id": str(user_id),
                        "title": title,
                        "body": body,
                        "params": params,
                        "link": f"/projects/{project_id}?tab=devsecops&view=findings",
                    }
                )
        session.rollback()
    summary["notifications"] = _notify(descriptors)
    summary["notifications_failed"] = len(descriptors) - summary["notifications"]
    if refreshed.busy or refreshed.failed or summary["notifications_failed"]:
        # Not an anchor: some deadlines may be stale, or some people were not
        # told. The next run covers this window again; a repeat alert is the
        # cheaper failure than a lost one.
        log.warning(
            "security_finding.sla_sweep.window_kept_open",
            busy=refreshed.busy,
            failed=refreshed.failed,
            notifications_failed=summary["notifications_failed"],
        )
        return summary
    summary["detail_code"] = DETAIL_CODE
    summary["detail_params"] = {
        "window_start": summary["window_start"],
        "window_end": summary["window_end"],
        "projects": summary["projects"],
        "findings_crossed": summary["findings_crossed"],
        "notifications": summary["notifications"],
    }
    log.info(
        "security_finding.sla_sweep.done",
        **{k: v for k, v in summary.items() if k not in ("detail_code", "detail_params")},
    )
    return summary


@celery_app.task(name=REFRESH_TASK_NAME)  # type: ignore[misc]
def security_finding_sla_refresh_task() -> dict[str, Any]:
    if not security_finding_states_enabled():
        return {"enabled": False, "skipped_reason": SYNC_SKIPPED_DISABLED}
    today = datetime.now(tz=UTC).date()
    refreshed = refresh_all(today=today, cause="sla_refresh")
    summary: dict[str, Any] = dict(refreshed.as_dict())
    log.info("security_finding.sla_refresh.done", **summary)
    if finding_history_enabled():
        # Unit 5-01b: judge only on deadlines this run refreshed. The pairs
        # it left busy or failed are left out until a pass refreshes them; a
        # policy change takes effect at the first refresh of its pair.
        if refreshed.left:
            log.warning(
                "finding_deadlines.judge.pairs_left_out",
                busy=summary["busy"],
                failed=summary["failed"],
            )
        with sync_session_scope() as session:
            judged: dict[str, Any] = dict(
                judge_deadlines(session, today=today, leave_out=refreshed.left).as_dict()
            )
        judged["pairs_left_out"] = len(refreshed.left)
        log.info("finding_deadlines.judge.done", **judged)
        summary["deadline_outcomes"] = judged
    if summary["failed"]:
        raise TaskPartsFailed(f"SLA refresh failed for {summary['failed']} checks")
    return {"enabled": True, **summary}


@celery_app.task(name=SWEEP_TASK_NAME)  # type: ignore[misc]
def security_finding_sla_sweep_task() -> dict[str, Any]:
    """Never raises: an unexpected error becomes a run without a
    ``detail_code``, which is no anchor, so the next run covers its span."""
    try:
        return run_sweep()
    except Exception as exc:  # noqa: BLE001 - the next run covers this span
        log.warning("security_finding.sla_sweep.unexpected_error", error_type=type(exc).__name__)
        return {"enabled": True, "skipped_reason": unexpected_reason(exc)}


__all__ = [
    "DETAIL_CODE",
    "REFRESH_TASK_NAME",
    "SWEEP_TASK_NAME",
    "crossed_counts",
    "load_anchor",
    "message_text",
    "people_with_access",
    "run_sweep",
    "security_finding_sla_refresh_task",
    "security_finding_sla_sweep_task",
    "window_start",
]
