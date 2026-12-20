# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether the pending webhooks of unit 4-14 still arrive.

A host disables a webhook that keeps failing (GitLab after four failed
deliveries in a row), and nothing on the portal's side fails when it does:
the pending statuses just stop. ``commit_status_hook_receipts`` holds when a
verified delivery last arrived for each project; this module reads it for
two screens:

* :func:`project_hook_delivery`: the project settings notice of 4-18. The
  state (``none`` / ``recent`` / ``stale``) for everyone who can read the
  notice, the time for developers and above (the caller decides).
* :func:`stale_hook_projects`: the admin health panel. Projects that get
  pending statuses and posted a verdict in the last 24 hours (so their
  pipelines ran) with no delivery in that time.

Both answer nothing while ``COMMIT_STATUS_PENDING_ENABLED`` is off.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import commit_status_pending_enabled
from models import CommitStatusHookReceipt, GateVerdict, Project
from services import vcs_connection_service
from services.commit_status_guard import pending_status_name
from services.gate_verdict_service import reserved_status_name

#: No delivery for this long reads as stale.
STALE_AFTER = timedelta(hours=24)
#: Most stale projects listed by name; the count covers all of them.
STALE_LIST_LIMIT = 20
#: Most candidate projects judged per read (each costs a policy and target
#: resolution). Past it the count is a lower bound, which the response says.
CANDIDATE_LIMIT = 500

HookState = Literal["none", "recent", "stale"]


@dataclass(frozen=True)
class ProjectHookDelivery:
    state: HookState
    last_received_at: datetime | None


@dataclass(frozen=True)
class StaleProject:
    project_id: uuid.UUID
    project_name: str
    team_id: uuid.UUID
    last_received_at: datetime | None


@dataclass(frozen=True)
class StaleHooks:
    enabled: bool
    stale_total: int
    items: list[StaleProject]
    truncated: bool


async def _last_received(session: AsyncSession, project_id: uuid.UUID) -> datetime | None:
    last: datetime | None = await session.scalar(
        select(func.max(CommitStatusHookReceipt.received_at)).where(
            CommitStatusHookReceipt.project_id == project_id
        )
    )
    return last


async def project_hook_delivery(
    session: AsyncSession, project: Project
) -> ProjectHookDelivery | None:
    """The delivery state of a project that posts verdicts, or None while
    pending statuses are off or the project has no reserved status name
    (it never posted a verdict on its current repository)."""
    if not commit_status_pending_enabled():
        return None
    if await reserved_status_name(session, project) is None:
        return None
    last = await _last_received(session, project.id)
    if last is None:
        return ProjectHookDelivery("none", None)
    now = await session.scalar(select(func.now()))
    fresh = now is not None and now - last <= STALE_AFTER
    return ProjectHookDelivery("recent" if fresh else "stale", last)


async def _gets_pending(session: AsyncSession, project: Project) -> bool:
    target = await vcs_connection_service.resolve_status_target(session, project.id)
    if target is None:
        return False

    async def fixed(*_: object, **__: object) -> vcs_connection_service.PublisherTarget:
        return target

    eligibility = await pending_status_name(
        session,
        project,
        host_kind=target.host_kind,
        app_credential_ids=[target.app_credential_id] if target.app_credential_id else (),
        resolver=fixed,
    )
    return eligibility.status_name is not None


async def stale_hook_projects(session: AsyncSession) -> StaleHooks:
    """Projects whose pipelines ran (a verdict in the last 24 hours) and
    that get pending statuses, with no verified delivery in that time."""
    if not commit_status_pending_enabled():
        return StaleHooks(False, 0, [], False)
    cutoff = func.now() - STALE_AFTER
    last = (
        select(
            CommitStatusHookReceipt.project_id,
            func.max(CommitStatusHookReceipt.received_at).label("received_at"),
        )
        .group_by(CommitStatusHookReceipt.project_id)
        .subquery()
    )
    recent_verdict = (
        select(GateVerdict.id)
        .where(GateVerdict.project_id == Project.id, GateVerdict.created_at >= cutoff)
        .exists()
    )
    rows = (
        await session.execute(
            select(Project, last.c.received_at)
            .outerjoin(last, last.c.project_id == Project.id)
            .where(
                Project.archived_at.is_(None),
                recent_verdict,
                (last.c.received_at.is_(None)) | (last.c.received_at < cutoff),
            )
            .order_by(last.c.received_at.asc().nulls_first(), Project.name, Project.id)
            .limit(CANDIDATE_LIMIT + 1)
        )
    ).all()
    truncated = len(rows) > CANDIDATE_LIMIT
    stale: list[StaleProject] = []
    for project, received_at in rows[:CANDIDATE_LIMIT]:
        if await _gets_pending(session, project):
            stale.append(StaleProject(project.id, project.name, project.team_id, received_at))
    return StaleHooks(True, len(stale), stale[:STALE_LIST_LIMIT], truncated)


__all__ = [
    "CANDIDATE_LIMIT",
    "STALE_AFTER",
    "STALE_LIST_LIMIT",
    "ProjectHookDelivery",
    "StaleHooks",
    "StaleProject",
    "project_hook_delivery",
    "stale_hook_projects",
]
