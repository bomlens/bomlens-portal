# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Designating, replacing and revoking baseline upload keys (upload contract 4).

Callers authorize the project first (team admin to write). Which keys qualify
is not decided here: :func:`key_meets_baseline_conditions` is the function the
upload asks again on every arrival (contract 4.2), so what can be designated
and what counts as evidence cannot drift apart.

Rows are revoked, never deleted: runs point at them. Every write goes through
the ORM, so the audit listener records it.

Locking. A designation takes the key row ``FOR UPDATE``, and narrowing a key to
read-only updates that row before it looks for designations to revoke
(:func:`revoke_designations_of_key`). Whichever comes second therefore sees the
other: no designation can survive on a key that was narrowed meanwhile.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.pagination import PageParams
from core.security import CurrentUser
from models import APIKey, AuditLog, Project, ProjectSecurityCheckBaselineKey, User
from schemas.security_check_read import BaselineKeyCreate, BaselineKeyRead
from services import project_check_changes as changes
from services.api_key_service import _can_view_key
from services.policy_change_gate import WriteResult
from services.security_check_access import (
    key_meets_baseline_conditions,
    key_scope_covers,
    uploader_for_key,
)
from services.security_check_project_errors import (
    ApiKeyNotFound,
    BaselineKeyAlreadyDesignated,
    BaselineKeyIneligible,
    DeclarationIncomplete,
    DesignationAlreadyRevoked,
    DesignationNotFound,
    DesignationProjectArchived,
)

log = structlog.get_logger("security_check.baseline_keys")

Designation = ProjectSecurityCheckBaselineKey

_DECLARATIONS = ("declared_default_branch", "declared_full_scope", "declared_unfiltered")


async def baseline_ineligibility(
    session: AsyncSession, api_key: APIKey, project: Project
) -> str | None:
    """None when contract 4.1 conditions 1 to 3 hold, else a reason code:
    ``key_not_usable`` (revoked, expired, read-only, out of scope, or its issuer
    is gone) or ``issuer_role_insufficient``."""
    if await key_meets_baseline_conditions(session, api_key, project):
        return None
    uploader = await uploader_for_key(session, api_key)
    if (
        uploader is None
        or uploader.key is None
        or not await key_scope_covers(session, uploader.key, project)
    ):
        return "key_not_usable"
    return "issuer_role_insufficient"


async def _minted_by(session: AsyncSession, api_key: APIKey) -> tuple[str, uuid.UUID | None]:
    """``(key_kind, key_minted_by_user_id)``.

    A person's key was made by its issuer. A service account's key names the
    account as issuer, so the person is the actor of the audit row of the key's
    creation. None when that row is gone or anonymised (contract 4.5).
    """
    is_service_account = (
        await session.execute(
            select(User.is_service_account).where(User.id == api_key.created_by_user_id)
        )
    ).scalar_one_or_none()
    if not is_service_account:
        return "group_admin_issued", api_key.created_by_user_id
    actor = (
        await session.execute(
            select(AuditLog.actor_user_id)
            .where(
                AuditLog.target_table == "api_keys",
                AuditLog.target_id == str(api_key.id),
                AuditLog.action == "create",
            )
            .order_by(AuditLog.created_at)
            .limit(1)
        )
    ).scalar_one_or_none()
    return "service_account", actor


async def _read(
    session: AsyncSession, row: Designation, key: APIKey | None, project: Project
) -> BaselineKeyRead:
    active = row.revoked_at is None
    valid: bool | None = None
    if active:
        valid = key is not None and await key_meets_baseline_conditions(session, key, project)
    return BaselineKeyRead(
        id=row.id,
        check_type=row.check_type,
        api_key_id=row.api_key_id,
        key_prefix=key.key_prefix if key else None,
        key_name=key.name if key else None,
        declared_default_branch=row.declared_default_branch,
        declared_full_scope=row.declared_full_scope,
        declared_unfiltered=row.declared_unfiltered,
        declaration_note=row.declaration_note,
        key_kind=row.key_kind,
        key_minted_by_user_id=row.key_minted_by_user_id,
        designated_by_user_id=row.designated_by_user_id,
        designated_at=row.designated_at,
        revoked_at=row.revoked_at,
        revoked_by_user_id=row.revoked_by_user_id,
        revoke_reason=row.revoke_reason,
        revoke_note=row.revoke_note,
        active=active,
        valid=valid,
    )


async def list_designations(
    session: AsyncSession, project: Project, check_type: str, params: PageParams
) -> tuple[list[BaselineKeyRead], int]:
    """Designations of one check, revoked ones included, active first."""
    where = (Designation.project_id == project.id, Designation.check_type == check_type)
    total = int(
        (await session.execute(select(func.count()).select_from(Designation).where(*where)))
        .scalar_one()
    )
    rows = (
        await session.execute(
            select(Designation, APIKey)
            .outerjoin(APIKey, APIKey.id == Designation.api_key_id)
            .where(*where)
            .order_by(
                Designation.revoked_at.is_(None).desc(),
                Designation.designated_at.desc(),
                Designation.id,
            )
            .limit(params.limit)
            .offset(params.offset)
        )
    ).all()
    return [await _read(session, row, key, project) for row, key in rows], total


async def _locked_designation(
    session: AsyncSession, project_id: uuid.UUID, check_type: str, designation_id: uuid.UUID
) -> Designation:
    row = (
        await session.execute(
            select(Designation)
            .where(
                Designation.id == designation_id,
                Designation.project_id == project_id,
                Designation.check_type == check_type,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if row is None:
        raise DesignationNotFound()
    if row.revoked_at is not None:
        raise DesignationAlreadyRevoked()
    return row


def _revoke(row: Designation, *, by: uuid.UUID, reason: str, note: str | None = None) -> None:
    row.revoked_at = datetime.now(tz=UTC)
    row.revoked_by_user_id = by
    row.revoke_reason = reason
    row.revoke_note = note


async def _active_id(
    session: AsyncSession, project_id: uuid.UUID, check_type: str, api_key_id: uuid.UUID
) -> uuid.UUID | None:
    return (
        await session.execute(
            select(Designation.id).where(
                Designation.project_id == project_id,
                Designation.check_type == check_type,
                Designation.api_key_id == api_key_id,
                Designation.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()


async def designate(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    payload: BaselineKeyCreate,
) -> BaselineKeyRead | WriteResult:
    """Designate a key, revoking ``payload.replaces`` in the same transaction.

    Stage 4 (unit 4-05b): on a gate the project resolves to ``block`` this is
    a loosening change, which the organization's ``policy_change_approval``
    may turn into a change request (returned instead; nothing changes).
    """
    missing = [name for name in _DECLARATIONS if not getattr(payload, name)]
    if missing:
        raise DeclarationIncomplete(missing)
    key = (
        await session.execute(select(APIKey).where(APIKey.id == payload.api_key_id))
    ).scalar_one_or_none()
    # The actor may only name a key they can see, and learns nothing about
    # one they cannot.
    if key is None or not await _can_view_key(session, actor, key):
        raise ApiKeyNotFound()
    if project.archived_at is not None:
        raise DesignationProjectArchived()

    try:
        # The organization before the key row: every policy write takes it
        # first, so this and an approval of a request cannot deadlock.
        gate = await changes.open_project_gate(session, actor, project)
        # The project as it is now: an archive that landed while this waited
        # for the organization is refused as one that landed before. The row
        # lock makes an archive that comes later wait for this transaction.
        project = (
            await session.execute(
                select(Project)
                .where(Project.id == project.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one()
        if project.archived_at is not None:
            await session.rollback()
            raise DesignationProjectArchived()
        if gate.gated:
            requested = await _request_designation(
                session, actor, gate, project, check_type, payload
            )
            if requested is not None:
                return requested
        row, key = await designate_locked(
            session,
            actor,
            project,
            check_type,
            api_key_id=payload.api_key_id,
            replaces=payload.replaces,
            declaration_note=payload.declaration_note,
            check_visibility=False,
        )
        await changes.applied(session, gate)
        # No unique violation to catch: the lock on the key row, held to here,
        # makes a second designation of this key wait and then find this one.
        await session.commit()
    except DBAPIError as exc:
        await session.rollback()
        raise changes.busy(exc) from exc
    await session.refresh(row)
    log.info(
        "security_check.baseline_key.designated",
        actor_id=str(actor.id),
        project_id=str(project.id),
        check_type=check_type,
        designation_id=str(row.id),
        replaced=str(payload.replaces) if payload.replaces else None,
    )
    return await _read(session, row, key, project)


async def _checked_designation(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    *,
    api_key_id: uuid.UUID,
    replaces: uuid.UUID | None,
    check_visibility: bool,
) -> tuple[APIKey, Designation | None]:
    """The key, locked and eligible, and the designation it replaces, locked
    and active; the refusals of a designation in their order."""
    if check_visibility:
        visible = (
            await session.execute(select(APIKey).where(APIKey.id == api_key_id))
        ).scalar_one_or_none()
        if visible is None or not await _can_view_key(session, actor, visible):
            raise ApiKeyNotFound()
        if project.archived_at is not None:
            raise DesignationProjectArchived()
    key = (
        await session.execute(
            select(APIKey)
            .where(APIKey.id == api_key_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if key is None:
        raise ApiKeyNotFound()
    reason = await baseline_ineligibility(session, key, project)
    if reason is not None:
        raise BaselineKeyIneligible(reason)

    replaced: Designation | None = None
    if replaces is not None:
        replaced = await _locked_designation(session, project.id, check_type, replaces)
    existing = await _active_id(session, project.id, check_type, key.id)
    if existing is not None and (replaced is None or existing != replaced.id):
        raise BaselineKeyAlreadyDesignated(str(existing))
    return key, replaced


async def designate_locked(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    *,
    api_key_id: uuid.UUID,
    replaces: uuid.UUID | None,
    declaration_note: str | None,
    check_visibility: bool = True,
    change_request_id: uuid.UUID | None = None,
) -> tuple[Designation, APIKey]:
    """Designate under the organization's lock, ``actor`` as the designator.
    Does not commit. ``check_visibility`` repeats the key visibility and the
    archived check, for an approval applied after the request was made."""
    key, replaced = await _checked_designation(
        session,
        actor,
        project,
        check_type,
        api_key_id=api_key_id,
        replaces=replaces,
        check_visibility=check_visibility,
    )
    kind, minted_by = await _minted_by(session, key)
    if replaced is not None:
        _revoke(replaced, by=actor.id, reason="replaced")
        # Out of the partial unique index before the new row goes in.
        await session.flush()
    row = Designation(
        project_id=project.id,
        check_type=check_type,
        api_key_id=key.id,
        declared_default_branch=True,
        declared_full_scope=True,
        declared_unfiltered=True,
        declaration_note=declaration_note,
        key_kind=kind,
        key_minted_by_user_id=minted_by,
        designated_by_user_id=actor.id,
        # The applied request this designation carries out (migration 0125).
        change_request_id=change_request_id,
    )
    session.add(row)
    await session.flush()
    return row, key


async def _request_designation(
    session: AsyncSession,
    actor: CurrentUser,
    gate: changes.ProjectGate,
    project: Project,
    check_type: str,
    payload: BaselineKeyCreate,
) -> WriteResult | None:
    """Every refusal a direct designation would give, then the request the
    organization asks for, if any."""
    key, replaced = await _checked_designation(
        session,
        gate.principal,
        project,
        check_type,
        api_key_id=payload.api_key_id,
        replaces=payload.replaces,
        check_visibility=False,
    )
    judgment, mode = await changes.judge(
        session,
        project,
        check_type,
        lowers=True,
        field="baseline_key",
        before=str(replaced.api_key_id) if replaced is not None else None,
        after=str(key.id),
    )
    return await changes.request_if_asked(
        session,
        actor,
        gate,
        project,
        kind=changes.BASELINE_KEY,
        check_type=check_type,
        judgment=judgment,
        mode=mode,
        change={
            "operation": "designate",
            "api_key_id": str(key.id),
            "replaces": str(replaced.id) if replaced is not None else None,
            "previous_api_key_id": str(replaced.api_key_id) if replaced is not None else None,
            "declaration_note": payload.declaration_note,
        },
        justification=payload.declaration_note,
    )


async def revoke_designation(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    designation_id: uuid.UUID,
    *,
    note: str,
) -> WriteResult | None:
    """Revoke by hand. Earlier runs keep the eligibility they were given.

    Stage 4 (unit 4-05b): on a gate the project resolves to ``block`` this is
    a loosening change; the change request the organization asks for, if
    any, is returned instead (nothing changes).
    """
    try:
        gate = await changes.open_project_gate(session, actor, project)
        if gate.gated:
            row = await _locked_designation(session, project.id, check_type, designation_id)
            judgment, mode = await changes.judge(
                session,
                project,
                check_type,
                lowers=True,
                field="baseline_key",
                before=str(row.api_key_id),
                after=None,
            )
            requested = await changes.request_if_asked(
                session,
                actor,
                gate,
                project,
                kind=changes.BASELINE_KEY,
                check_type=check_type,
                judgment=judgment,
                mode=mode,
                change={
                    "operation": "revoke",
                    "designation_id": str(designation_id),
                    "previous_api_key_id": str(row.api_key_id),
                    "note": note,
                },
                justification=note,
            )
            if requested is not None:
                return requested
        await revoke_locked(
            session, project, check_type, designation_id, by_user_id=actor.id, note=note
        )
        await changes.applied(session, gate)
        await session.commit()
    except DBAPIError as exc:
        await session.rollback()
        raise changes.busy(exc) from exc
    log.info(
        "security_check.baseline_key.revoked",
        actor_id=str(actor.id),
        project_id=str(project.id),
        check_type=check_type,
        designation_id=str(designation_id),
    )
    return None


async def revoke_locked(
    session: AsyncSession,
    project: Project,
    check_type: str,
    designation_id: uuid.UUID,
    *,
    by_user_id: uuid.UUID,
    note: str,
) -> Designation:
    """Revoke by hand under the organization's lock. Does not commit."""
    row = await _locked_designation(session, project.id, check_type, designation_id)
    _revoke(row, by=by_user_id, reason="manual", note=note)
    await session.flush()
    return row


async def revoke_designations_of_key(
    session: AsyncSession, api_key_id: uuid.UUID, *, by: uuid.UUID
) -> int:
    """Revoke every active designation of a key that became read-only.

    The caller has already written the key row (which is what serialises this
    against :func:`designate`) and owns the transaction.
    """
    rows = (
        await session.execute(
            select(Designation, Project.team_id)
            .join(Project, Project.id == Designation.project_id)
            .where(Designation.api_key_id == api_key_id, Designation.revoked_at.is_(None))
            .with_for_update(of=Designation)
            .execution_options(populate_existing=True)
        )
    ).all()
    for row, team_id in rows:
        # One flush per row: the audit listener takes the team from the context
        # at flush time, and the rows can belong to different teams.
        bind_audit_team(team_id)
        _revoke(row, by=by, reason="key_narrowed_read_only")
        await session.flush()
    return len(rows)


__all__ = [
    "baseline_ineligibility",
    "designate",
    "designate_locked",
    "revoke_locked",
    "list_designations",
    "revoke_designation",
    "revoke_designations_of_key",
]
