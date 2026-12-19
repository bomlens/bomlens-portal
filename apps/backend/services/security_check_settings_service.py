# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Declaring a security check not applicable to a project, and withdrawing it.

Callers authorize the project first (team admin). The row is kept when a
declaration is withdrawn (the app role has no DELETE), with the reason of the
withdrawal, and every write goes through the ORM so the audit listener
records who changed it and why.

Stage 4 (unit 4-05b, :mod:`services.project_check_changes`): declaring a gate
not applicable while the project resolves it to ``block`` is a loosening
change. Under the organization's ``policy_change_approval`` it may open a
change request instead of applying (202, nothing changed). Under ``off``,
the default, the path answers and audits as it did before.
"""

from __future__ import annotations

import uuid

import structlog
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from core.security import CurrentUser
from models import Project, ProjectSecurityCheckSetting, User
from models.security_check_vocab import NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES
from schemas.security_check_read import SecurityCheckSettingRead, SecurityCheckSettingUpdate
from services import project_check_changes as changes
from services.policy_change_gate import WriteResult
from services.security_check_project_errors import (
    DeclarationProjectArchived,
    NotApplicableNotAllowed,
)

log = structlog.get_logger("security_check.settings")


async def write_applicability(
    session: AsyncSession,
    project: Project,
    check_type: str,
    *,
    not_applicable: bool,
    reason: str | None,
    by_user_id: uuid.UUID | None,
    change_request_id: uuid.UUID | None = None,
) -> tuple[ProjectSecurityCheckSetting | None, bool]:
    """Write the declaration on a project row the caller has locked. Returns
    the row and whether anything changed. Does not commit.

    ``change_request_id``: the applied request this write carries out (its
    applier passes it). A declaration records it (migration 0125); a
    declaration made directly records None, a withdrawal clears it, and a
    reason-only change keeps the one the declaration had, whoever approved
    the change (None stays None)."""
    if not_applicable and project.archived_at is not None:
        raise DeclarationProjectArchived()
    row = await session.get(
        ProjectSecurityCheckSetting, (project.id, check_type), populate_existing=True
    )
    changed = False
    if row is None:
        if not_applicable:
            row = ProjectSecurityCheckSetting(
                project_id=project.id,
                check_type=check_type,
                not_applicable=True,
                reason=reason,
                updated_by_user_id=by_user_id,
                change_request_id=change_request_id,
            )
            session.add(row)
            changed = True
    elif row.not_applicable != not_applicable or (not_applicable and row.reason != reason):
        if not not_applicable:
            row.change_request_id = None
        elif not row.not_applicable:
            # A new declaration. A reason-only change, even one approved
            # through an ``all`` request, keeps the declaration's own link:
            # its approver saw a wording change, not the exemption.
            row.change_request_id = change_request_id
        row.not_applicable = not_applicable
        row.reason = reason
        # The same wording as last time is still the reason of this change.
        flag_modified(row, "reason")
        row.updated_by_user_id = by_user_id
        changed = True
    if changed:
        await session.flush()
    return row, changed


async def set_applicability(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    payload: SecurityCheckSettingUpdate,
) -> SecurityCheckSettingRead | WriteResult:
    if check_type in NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES:
        raise NotApplicableNotAllowed(check_type)
    try:
        # The organization first (every policy write takes it first), then
        # the project row, which is the lock: two first declarations would
        # otherwise both insert the same primary key.
        gate = await changes.open_project_gate(session, actor, project)
        locked = (
            await session.execute(
                select(Project)
                .where(Project.id == project.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one()
        # Withdrawing stays possible on an archived project, like revoking a key.
        if payload.not_applicable and locked.archived_at is not None:
            raise DeclarationProjectArchived()
        if gate.gated:
            requested = await _request_if_asked(session, actor, gate, locked, check_type, payload)
            if requested is not None:
                return requested
        row, changed = await write_applicability(
            session,
            locked,
            check_type,
            not_applicable=payload.not_applicable,
            reason=payload.reason,
            by_user_id=actor.id,
        )
        if changed:
            await changes.applied(session, gate)
        # Read the answer while the row is still locked: after the commit another
        # admin may already have changed it.
        result = SecurityCheckSettingRead(
            check_type=check_type,
            not_applicable=False,
            reason=None,
            declared_by_display_name=None,
            declared_at=None,
        )
        if row is not None and row.not_applicable:
            await session.flush()
            await session.refresh(row)
            name = (
                await session.execute(
                    select(User.full_name).where(User.id == row.updated_by_user_id)
                )
            ).scalar_one_or_none()
            result = SecurityCheckSettingRead(
                check_type=check_type,
                not_applicable=True,
                reason=row.reason,
                declared_by_display_name=name,
                declared_at=row.updated_at,
            )
        await session.commit()
    except DBAPIError as exc:
        await session.rollback()
        raise changes.busy(exc) from exc
    if changed:
        log.info(
            "security_check.applicability.changed",
            actor_id=str(actor.id),
            project_id=str(project.id),
            check_type=check_type,
            not_applicable=payload.not_applicable,
        )
    return result


async def _request_if_asked(
    session: AsyncSession,
    actor: CurrentUser,
    gate: changes.ProjectGate,
    project: Project,
    check_type: str,
    payload: SecurityCheckSettingUpdate,
) -> WriteResult | None:
    row = await session.get(
        ProjectSecurityCheckSetting, (project.id, check_type), populate_existing=True
    )
    declared = row is not None and row.not_applicable
    if row is None:
        would_change = payload.not_applicable
    else:
        would_change = row.not_applicable != payload.not_applicable or (
            payload.not_applicable and row.reason != payload.reason
        )
    if not would_change:
        # Nothing to change, so nothing to approve: the write goes on and
        # writes nothing, as before.
        return None
    judgment, mode = await changes.judge(
        session,
        project,
        check_type,
        lowers=payload.not_applicable and not declared,
        field="not_applicable",
        before=declared,
        after=payload.not_applicable,
    )
    return await changes.request_if_asked(
        session,
        actor,
        gate,
        project,
        kind=changes.NOT_APPLICABLE,
        check_type=check_type,
        judgment=judgment,
        mode=mode,
        change={
            "not_applicable": payload.not_applicable,
            "reason": payload.reason,
            "previous": {
                "not_applicable": declared,
                "reason": row.reason if row is not None else None,
            },
        },
        justification=payload.reason,
    )


__all__ = ["set_applicability", "write_applicability"]
