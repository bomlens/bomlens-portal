# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Updating a project where the update may restore it from the archive.

Apart from ``project_service`` because the build gate imports that module and
may read the finding exceptions only through the read service (held by
``test_active_exception_reader_guard``), while a restore records them.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import security_finding_api_lock_timeout_seconds
from core.security import CurrentUser
from models import Project
from models.auth import Group
from schemas.scan import ProjectUpdate
from services import project_service
from services.approval_core import is_lock_busy
from services.finding_exception_service import (
    LockBudgetSpent,
    lock_project_pairs,
    refresh_restored_project,
)
from services.finding_priority_store import request_recompute_after_commit
from services.gate_verdict_triggers import request_reevaluation_after_commit
from services.project_service import ProjectBusy, ProjectNotFound, RestoreSteps


async def update_project(
    session: AsyncSession, *, project_id: uuid.UUID, payload: ProjectUpdate, actor: CurrentUser
) -> Project:
    """:func:`project_service.update_project`, able to restore. Raises
    :class:`ProjectBusy` when a restore cannot get its locks in time."""
    return await project_service.update_project(
        session, project_id=project_id, payload=payload, actor=actor, restore_steps=_STEPS
    )


async def _lock_judgments(session: AsyncSession, project_id: uuid.UUID) -> None:
    """The gates' judgment locks, as the ingest, a finishing scan and a verdict
    write take them: before any other lock."""
    try:
        await lock_project_pairs(session, project_id)
    except (LockBudgetSpent, DBAPIError) as exc:
        raise await _busy_or_reraise(session, exc) from exc


async def _lock_rows(session: AsyncSession, project: Project) -> None:
    """The group and then the project, as a group delete does. A group delete
    removes archived projects, so it must finish before the restore (which then
    finds no project) or start after it (and is refused, because the group has
    an active project).
    """
    project_id, group_id = project.id, project.team_id
    try:
        wait = f"{security_finding_api_lock_timeout_seconds() * 1000}ms"
        await session.execute(select(func.set_config("lock_timeout", wait, True)))
        await session.execute(
            select(Group.id).where(Group.id == group_id).with_for_update(read=True, key_share=True)
        )
        locked = await session.execute(
            select(Project)
            .where(Project.id == project_id)
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    except (LockBudgetSpent, DBAPIError) as exc:
        raise await _busy_or_reraise(session, exc) from exc
    if locked.scalar_one_or_none() is None:
        raise ProjectNotFound(f"project {project_id} not found")


async def _after(session: AsyncSession, project_id: uuid.UUID, actor: CurrentUser) -> None:
    """Bring up to date what stood still while the project was archived: the
    exceptions recorded on its findings and their deadlines in the restore's
    transaction, its priorities and open gate verdicts once that commits.
    Everything else reads ``archived_at`` when it runs.
    """
    try:
        await refresh_restored_project(session, project_id, actor_id=actor.id)
    except (LockBudgetSpent, DBAPIError) as exc:
        raise await _busy_or_reraise(session, exc) from exc
    request_recompute_after_commit(
        session.sync_session, project_ids=[project_id], cause="project_restored"
    )
    request_reevaluation_after_commit(session, [project_id], cause="project_restored")


async def _busy_or_reraise(session: AsyncSession, exc: Exception) -> ProjectBusy:
    """Roll back, and answer a lock that did not come in time as busy."""
    await session.rollback()
    if isinstance(exc, DBAPIError) and not is_lock_busy(exc):
        raise exc
    return ProjectBusy("an upload or a group change is in progress; try again shortly")


_STEPS = RestoreSteps(lock_judgments=_lock_judgments, lock_rows=_lock_rows, after=_after)


__all__ = ["update_project"]
