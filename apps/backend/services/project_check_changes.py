# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Not-applicable declarations and baseline keys as policy changes (unit 4-05b).

Declaring a gate not applicable to a project, and designating, replacing or
revoking the key whose uploads count as a gate's evidence, each change what a
project's gate decides without touching a policy row. On a gate whose
enforcement is ``block`` either is a way around the block: a declared gate is
no longer required to run, and a different evidence key can resolve results
by uploading a document without them (posture plan, rules of the
not-applicable table and of the baseline key table). So, from stage 4:

* On a gate the project resolves to ``enforcement_mode = block``
  (``services.security_check_policy``, the 4-04 resolver), declaring it not
  applicable, and designating, replacing or revoking its baseline key, are
  loosening changes. Withdrawing a declaration, or changing only its reason,
  is not.
* What a write does follows ``organizations.policy_change_approval`` exactly
  as for the policy rows (``services.policy_change_gate``): ``off`` applies
  (the behaviour before this unit), ``loosening_only`` opens a change request
  for a loosening change and applies the rest, ``all`` opens one for every
  change. A request changes nothing until another administrator of the
  project's group approves it.

Every path takes the organization row first, then its own rows, and raises
``policy_revision`` when it changes something, so a request worked out
against an older state is refused at approval (409 ``revision_conflict``).

Importing this module registers the ``not_applicable`` and ``baseline_key``
appliers with the change request registry. A project does not move between
groups (``ProjectUpdate`` has no ``team_id``), so the request's group is the
project's group for its whole life; the ``current_group`` handlers read it
anyway, so a decision follows the project if that ever changes.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser, _has_at_least
from models import Organization, Project, Team
from models.change_request import ChangeRequest
from services import approval_core
from services import change_request_service as crs
from services.check_policy_service import _refuse_if_judged_otherwise
from services.policy_change_gate import (
    OFF,
    REQUESTED,
    CheckPolicyBusy,
    FieldLoosening,
    Judgment,
    WriteResult,
    judged_with,
    lock_organization,
    needs_request,
    raise_revision,
    recheck_revision,
    refuse_unless_requests_enabled,
)
from services.security_check_access import effective_project_role
from services.security_check_policy import resolve_check_policy
from services.security_check_project_access import MANAGE_MIN_ROLE
from services.security_check_project_errors import (
    ProjectNotVisible,
    RoleInsufficient,
    SecurityCheckProblem,
)

log = structlog.get_logger("security_check.policy_changes")

#: The enforcement mode under which these changes loosen.
BLOCK = "block"

NOT_APPLICABLE = "not_applicable"
BASELINE_KEY = "baseline_key"

_BUSY_MESSAGE = "another policy change holds the organization; try again"


@dataclass
class ProjectGate:
    """The organization held for one project write, and what it asks for."""

    organization: Organization
    #: False under ``off``: the write behaves as it did before stage 4.
    gated: bool
    #: The caller as the database has them under the lock (the signed-in
    #: principal when not gated).
    principal: CurrentUser


def busy(exc: DBAPIError) -> Exception:
    """The 503 for a lock wait past the limit, or the error itself."""
    if approval_core.is_lock_busy(exc):
        return CheckPolicyBusy(_BUSY_MESSAGE)
    return exc


async def open_project_gate(
    session: AsyncSession, actor: CurrentUser, project: Project
) -> ProjectGate:
    """Lock the project's organization and, when the organization asks for
    approval of policy changes, authorize the caller again under the lock
    (404 when the project is no longer theirs to see, 403 below group
    admin), as the route did before the wait."""
    organization_id = (
        await session.execute(select(Team.organization_id).where(Team.id == project.team_id))
    ).scalar_one()
    organization = await lock_organization(session, organization_id)
    if organization.policy_change_approval == OFF:
        return ProjectGate(organization, gated=False, principal=actor)
    fresh = await crs.principal_of(session, actor.id)
    team_id = (
        await session.execute(select(Project.team_id).where(Project.id == project.id))
    ).scalar_one_or_none()
    role = (
        await effective_project_role(session, fresh, team_id)
        if fresh is not None and team_id is not None
        else None
    )
    if fresh is None or role is None:
        raise ProjectNotVisible()
    if not _has_at_least(role, MANAGE_MIN_ROLE):
        raise RoleInsufficient(MANAGE_MIN_ROLE)
    return ProjectGate(organization, gated=True, principal=fresh)


async def _gate_enforcement(session: AsyncSession, project_id: uuid.UUID, check_type: str) -> str:
    """The enforcement mode the project's gate resolves to now."""
    return (await resolve_check_policy(session, project_id, check_type)).enforcement_mode


async def judge(
    session: AsyncSession,
    project: Project,
    check_type: str,
    *,
    lowers: bool,
    field: str,
    before: object,
    after: object,
) -> tuple[Judgment, str]:
    """A loosening when ``lowers`` and the gate blocks; and the gate's mode."""
    mode = await _gate_enforcement(session, project.id, check_type)
    loosening = lowers and mode == BLOCK
    loosened = (
        (FieldLoosening(project.team_id, field, before, after, project_id=project.id),)
        if loosening
        else ()
    )
    judgment = Judgment(
        classification="loosening" if loosening else "other",
        loosened=loosened,
        loosened_count=len(loosened),
        affected_project_count=1,
        loosened_project_count=1 if loosening else 0,
        changed_groups=(project.team_id,),
    )
    return judgment, mode


async def request_if_asked(
    session: AsyncSession,
    actor: CurrentUser,
    gate: ProjectGate,
    project: Project,
    *,
    kind: str,
    check_type: str,
    judgment: Judgment,
    mode: str,
    change: dict[str, Any],
    justification: str | None,
) -> WriteResult | None:
    """Open the change request the organization's setting asks for (it
    commits), or None to apply the write directly."""
    organization = gate.organization
    if not gate.gated or not needs_request(
        organization.policy_change_approval, judgment.is_loosening
    ):
        return None
    refuse_unless_requests_enabled()
    revision = organization.policy_revision
    request = await crs.create_request(
        session,
        actor,
        organization_id=organization.id,
        group_id=project.team_id,
        target_kind=kind,
        target_id=project.id,
        target_key=check_type,
        payload={
            "project_id": str(project.id),
            "check_type": check_type,
            "enforcement_mode": mode,
            **change,
            "judged_with": judged_with(),
            **judgment.payload(),
        },
        classification=judgment.classification,
        base_revision=revision,
        justification=justification,
    )
    log.info(
        "security_check.policy_change.requested",
        change_request_id=str(request.id),
        target_kind=kind,
        check_type=check_type,
        classification=judgment.classification,
    )
    return WriteResult(
        outcome=REQUESTED, judgment=judgment, policy_revision=revision, change_request=request
    )


async def applied(session: AsyncSession, gate: ProjectGate) -> None:
    """A direct write changed something: the revision moves with it."""
    await raise_revision(session, gate.organization.id)


# ---------------------------------------------------------------------------
# Appliers
# ---------------------------------------------------------------------------


def unappliable(message: str) -> crs.ChangeRequestApplyUnavailable:
    return crs.ChangeRequestApplyUnavailable(message)


def request_payload(request: ChangeRequest) -> dict[str, Any]:
    """The request's payload, after checking it names its own target."""
    payload = request.payload if isinstance(request.payload, dict) else {}
    if (
        payload.get("project_id") != str(request.target_id)
        or payload.get("check_type") != request.target_key
    ):
        raise unappliable("the request does not name the project and gate it changes")
    return payload


async def project_group(session: AsyncSession, request: ChangeRequest) -> uuid.UUID | None:
    """Where the request's project is now; the stored group when it is gone."""
    group_id = (
        await session.execute(select(Project.team_id).where(Project.id == request.target_id))
    ).scalar_one_or_none()
    return group_id if group_id is not None else request.group_id


async def project_authority(
    session: AsyncSession, principal: CurrentUser, request: ChangeRequest
) -> bool:
    """Group admin or above on the project's group, as the direct write needs."""
    group_id = await project_group(session, request)
    if group_id is None:
        return False
    role = await effective_project_role(session, principal, group_id)
    return role is not None and _has_at_least(role, MANAGE_MIN_ROLE)


async def locked_project(session: AsyncSession, request: ChangeRequest) -> Project:
    project = (
        await session.execute(
            select(Project)
            .where(Project.id == request.target_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if project is None:
        raise unappliable("the project is gone")
    return project


async def apply_not_applicable_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Make the declaration (or withdrawal) a ``not_applicable`` request asked for."""
    from services.security_check_settings_service import write_applicability

    await recheck_revision(session, request)
    payload = request_payload(request)
    _refuse_if_judged_otherwise(payload)
    not_applicable = payload.get("not_applicable")
    reason = payload.get("reason")
    if not isinstance(not_applicable, bool) or not (reason is None or isinstance(reason, str)):
        raise unappliable("the request does not say what to declare")
    project = await locked_project(session, request)
    try:
        await write_applicability(
            session,
            project,
            request.target_key,
            not_applicable=not_applicable,
            reason=reason,
            by_user_id=request.requested_by_user_id,
            change_request_id=request.id,
        )
    except SecurityCheckProblem as exc:
        raise unappliable(exc.detail) from exc


async def apply_baseline_key_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Make the designation, replacement or revocation a ``baseline_key``
    request asked for, with the requester as the one who made it."""
    from services.security_check_baseline_service import designate_locked, revoke_locked

    await recheck_revision(session, request)
    payload = request_payload(request)
    _refuse_if_judged_otherwise(payload)
    project = await locked_project(session, request)
    operation = payload.get("operation")
    try:
        if operation == "designate":
            requester = (
                await crs.principal_of(session, request.requested_by_user_id)
                if request.requested_by_user_id
                else None
            )
            if requester is None:
                raise unappliable("the person who asked is gone")
            await designate_locked(
                session,
                requester,
                project,
                request.target_key,
                api_key_id=_uuid(payload.get("api_key_id")),
                replaces=_uuid(payload.get("replaces"), optional=True),
                declaration_note=_note(payload.get("declaration_note")),
                change_request_id=request.id,
            )
        elif operation == "revoke":
            note = payload.get("note")
            if not isinstance(note, str) or not note.strip():
                raise unappliable("the request does not say why the key is revoked")
            if request.requested_by_user_id is None:
                raise unappliable("the person who asked is gone")
            await revoke_locked(
                session,
                project,
                request.target_key,
                _uuid(payload.get("designation_id")),
                by_user_id=request.requested_by_user_id,
                note=note,
            )
        else:
            raise unappliable("the request does not say what to do with the key")
    except SecurityCheckProblem as exc:
        raise unappliable(exc.detail) from exc


def _uuid(value: Any, *, optional: bool = False) -> Any:
    if value is None and optional:
        return None
    try:
        return uuid.UUID(str(value))
    except ValueError as exc:
        raise unappliable("the request names no key") from exc


def _note(value: Any) -> str | None:
    if value is None or isinstance(value, str):
        return value
    raise unappliable("the request's declaration note is not text")


crs.register_target_handler(
    NOT_APPLICABLE,
    crs.TargetHandler(
        apply=apply_not_applicable_request,
        current_group=project_group,
        authority=project_authority,
    ),
)
crs.register_target_handler(
    BASELINE_KEY,
    crs.TargetHandler(
        apply=apply_baseline_key_request,
        current_group=project_group,
        authority=project_authority,
    ),
)


__all__ = [
    "BASELINE_KEY",
    "BLOCK",
    "NOT_APPLICABLE",
    "ProjectGate",
    "apply_baseline_key_request",
    "apply_not_applicable_request",
    "applied",
    "busy",
    "judge",
    "open_project_gate",
    "project_authority",
    "project_group",
    "request_if_asked",
]
