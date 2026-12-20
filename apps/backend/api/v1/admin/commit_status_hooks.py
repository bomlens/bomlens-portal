# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Admin health of the pending webhooks and the forgery check (unit 4-14).

Endpoint: ``GET /v1/admin/commit-status-hooks``. Super admin only (the
parent admin router hides it from everyone else with 404). Pure read:

* ``stale``: projects that get pending statuses and posted a verdict in the
  last 24 hours (their pipelines ran) with no verified Pipeline Hook or app
  delivery in that time, most likely a webhook the host disabled
  (:mod:`services.commit_status_hook_health`);
* ``check_runs_refused``: projects whose check runs the host would not list
  in the last 7 days (a GitHub App without the checks read permission), so
  the forgery check cannot see a check run named like the gate
  (:mod:`services.commit_status_guard_problems`).

While ``COMMIT_STATUS_PENDING_ENABLED`` is off, ``enabled`` is false and
the stale part is empty; the check-run part reads the forgery check, which
has its own switch.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.security import CurrentUser, require_super_admin_or_404
from models import Project
from services.commit_status_guard_problems import check_runs_refused
from services.commit_status_hook_health import STALE_LIST_LIMIT, stale_hook_projects

router = APIRouter(prefix="/commit-status-hooks", tags=["admin"])


class StaleHookProject(BaseModel):
    project_id: uuid.UUID
    project_name: str
    team_id: uuid.UUID
    last_received_at: datetime | None


class CheckRunsRefusedProject(BaseModel):
    project_id: uuid.UUID
    project_name: str
    seen_at: datetime


class CommitStatusHooksOut(BaseModel):
    enabled: bool
    stale_total: int
    stale: list[StaleHookProject]
    #: More projects than the read judges at once: ``stale_total`` is a floor.
    truncated: bool
    check_runs_refused_total: int
    check_runs_refused: list[CheckRunsRefusedProject]


@router.get(
    "",
    response_model=CommitStatusHooksOut,
    summary="Pending webhook deliveries that stopped, and check runs the host refused (admin)",
)
async def get_commit_status_hooks(
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> CommitStatusHooksOut:
    stale = await stale_hook_projects(session)
    refused = await asyncio.to_thread(check_runs_refused)
    names: dict[uuid.UUID, str] = {}
    if refused:
        rows = await session.execute(
            select(Project.id, Project.name).where(
                Project.id.in_(list(refused)), Project.archived_at.is_(None)
            )
        )
        names = {project_id: name for project_id, name in rows.all()}
    listed = sorted(
        (
            CheckRunsRefusedProject(project_id=pid, project_name=names[pid], seen_at=seen)
            for pid, seen in refused.items()
            if pid in names
        ),
        key=lambda item: (item.project_name, str(item.project_id)),
    )
    return CommitStatusHooksOut(
        enabled=stale.enabled,
        stale_total=stale.stale_total,
        stale=[
            StaleHookProject(
                project_id=item.project_id,
                project_name=item.project_name,
                team_id=item.team_id,
                last_received_at=item.last_received_at,
            )
            for item in stale.items
        ],
        truncated=stale.truncated,
        check_runs_refused_total=len(listed),
        check_runs_refused=listed[:STALE_LIST_LIMIT],
    )
