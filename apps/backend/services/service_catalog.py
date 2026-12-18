# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Services: list, detail, create, update, project links and attribute history
(DevSecOps stage 3, unit 3-05).

The rules this module holds, from the stage 3 plan (D3-3, D3-9, revision 1)
and the 3-04 security review:

- Reads. A service is visible to whoever can reach its owner group
  (:func:`core.authz.can_access_group`, cascade-aware). Its linked projects
  are filtered every time by three conditions together: the caller may read
  the project (:func:`core.authz.team_scope_filter`), the project's group is
  in the owner group's organization and in the owner group's tree now
  (:func:`services.group_service.subtree_scope_filter`), and the project is
  not archived. The 0119 triggers
  check a link only when it is written, so a group reparent, a project move or
  ``GROUP_CASCADE_ENABLED`` turned off can leave a link outside the tree; that
  link is dropped from the detail and from every count. :func:`linked_project_scope`
  is the one place this is decided.
- Order of refusals: 404 for anything the caller may not see (the service,
  the project to link, the group to move to), then 403 for a grade too low,
  then 409 for a state (archived project, existing link, taken name, a move
  that would leave a link outside the new tree). A link the trigger refuses
  answers the same 404 as a hidden project, and no answer carries a
  constraint name or database text.
- Every write needs Team Admin (``group_admin``) of the owner group or a super
  admin, so exposure and environment are covered (D3-9). A move needs it on
  both the old and the new group. ``organization_id`` always comes from the
  owner group, never from the client.
- Writes go through ORM instances (``session.add``, attribute set,
  ``session.delete``), so the audit listener records each one; the audit row
  of the owner group is bound with :func:`core.audit.bind_audit_team` first.
  ``tests/unit/test_services_write_guard.py`` refuses Core statements on the
  two tables anywhere outside the migrations.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from core.audit import bind_audit_team
from core.authz import (
    can_access_group,
    group_visibility_filter,
    is_super_admin,
    super_admin_reaches,
    team_scope_filter,
)
from core.config import group_cascade_enabled
from core.security import CurrentUser
from models import AuditLog, Project
from models.auth import Group
from models.service import Service, ServiceProject
from services.group_role import GROUP_ADMIN_ROLES
from services.group_service import effective_role_at, subtree_scope_filter

log = structlog.get_logger("service_catalog")

#: Problem types of the 409 answers, one per state.
CONFLICT_NAME_TAKEN = "https://docs.trustedoss.io/errors/service-name-taken"
CONFLICT_ALREADY_LINKED = "https://docs.trustedoss.io/errors/service-project-already-linked"
CONFLICT_PROJECT_ARCHIVED = "https://docs.trustedoss.io/errors/service-project-archived"
CONFLICT_OWNER_MOVE = "https://docs.trustedoss.io/errors/service-owner-move-leaves-link"

_SQLSTATE_UNIQUE = "23505"
_SQLSTATE_CHECK = "23514"


class ServiceCatalogError(Exception):
    """Base of the refusals; the router turns each into a problem response."""

    status_code = 400
    title = "Bad Request"
    type_ = "about:blank"


class ServiceNotFound(ServiceCatalogError):
    status_code = 404
    title = "Service Not Found"


class ServiceProjectNotFound(ServiceCatalogError):
    """The project to link or unlink is not there for this caller.

    One answer for: no such project, a project the caller may not read, a
    project outside the owner group's organization or tree, the trigger
    refusing the link, and (on unlink) no such link.
    """

    status_code = 404
    title = "Project Not Found"


class ServiceGroupNotFound(ServiceCatalogError):
    status_code = 404
    title = "Group Not Found"


class ServiceForbidden(ServiceCatalogError):
    status_code = 403
    title = "Forbidden"


class ServiceConflict(ServiceCatalogError):
    status_code = 409
    title = "Conflict"

    def __init__(self, message: str, *, type_: str) -> None:
        super().__init__(message)
        self.type_ = type_


@dataclass(frozen=True)
class ServiceView:
    """A service with what the caller may see of it."""

    service: Service
    owner_group_name: str
    linked_project_count: int


@dataclass(frozen=True)
class LinkedProjectView:
    id: uuid.UUID
    name: str
    slug: str
    group_id: uuid.UUID
    linked_at: datetime


@dataclass(frozen=True)
class HistoryEntry:
    at: datetime
    action: str
    actor_user_id: uuid.UUID | None
    diff: dict[str, Any]


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------


def linked_project_scope(
    actor: CurrentUser, *, owner_group_id: uuid.UUID, organization_id: uuid.UUID
) -> ColumnElement[bool]:
    """The linked projects of one service that *actor* sees, as a WHERE clause
    on ``projects``.

    All three must hold: the caller may read the project, the project's group
    is in the service's organization and in the owner group's tree as the
    tree is now, and the project is not archived. Every read and count of
    linked projects uses this, so a stale link is dropped everywhere alike.
    """
    in_tree = Project.group_id.in_(
        select(Group.id).where(
            subtree_scope_filter([owner_group_id]),
            Group.organization_id == organization_id,
        )
    )
    return and_(team_scope_filter(actor), in_tree, Project.archived_at.is_(None))


async def _counts(
    session: AsyncSession, actor: CurrentUser, services: Sequence[Service]
) -> dict[uuid.UUID, int]:
    """Visible linked projects per service, one query for a page of services."""
    if not services:
        return {}
    by_owner: dict[tuple[uuid.UUID, uuid.UUID], list[uuid.UUID]] = {}
    for service in services:
        by_owner.setdefault((service.owner_group_id, service.organization_id), []).append(
            service.id
        )
    branches = [
        and_(
            ServiceProject.service_id.in_(ids),
            linked_project_scope(actor, owner_group_id=owner, organization_id=org),
        )
        for (owner, org), ids in by_owner.items()
    ]
    rows = await session.execute(
        select(ServiceProject.service_id, func.count())
        .join(Project, Project.id == ServiceProject.project_id)
        .where(or_(*branches))
        .group_by(ServiceProject.service_id)
    )
    return {row[0]: int(row[1]) for row in rows}


async def _group_names(session: AsyncSession, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    rows = await session.execute(select(Group.id, Group.name).where(Group.id.in_(ids)))
    return {row.id: row.name for row in rows}


async def _role_at(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> str | None:
    """The caller's role at *group_id*: the nearest membership on the group's
    path when the cascade is on, the group's own otherwise, read from the
    principal's own roles."""
    if is_super_admin(actor) and await super_admin_reaches(session, actor, group_id):
        return "super_admin"
    path: list[uuid.UUID] = []
    if group_cascade_enabled():
        stored = (
            await session.execute(select(Group.path).where(Group.id == group_id))
        ).scalar_one_or_none()
        path = list(stored or [])
    return effective_role_at(dict(actor.team_roles), path, group_id)


async def _assert_admin(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> None:
    if await _role_at(session, actor, group_id) not in GROUP_ADMIN_ROLES:
        log.warning("authz.service_write_denied", actor_id=str(actor.id), group_id=str(group_id))
        raise ServiceForbidden("changing a service needs Team Admin of its owner group")


async def _visible_service(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID
) -> Service:
    service = await session.get(Service, service_id)
    if service is None or not await can_access_group(session, actor, service.owner_group_id):
        raise ServiceNotFound(f"service {service_id} not found")
    return service


async def _visible_group(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> Group:
    group = await session.get(Group, group_id)
    if group is None or not await can_access_group(session, actor, group_id):
        raise ServiceGroupNotFound(f"group {group_id} not found")
    return group


async def _readable_project(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> Project:
    """The project if the caller may read it, archived or not; else 404."""
    stmt = select(Project).where(Project.id == project_id, team_scope_filter(actor))
    project = (await session.execute(stmt)).scalar_one_or_none()
    if project is None:
        raise ServiceProjectNotFound(f"project {project_id} not found")
    return project


def _db_error(exc: IntegrityError) -> tuple[str | None, str | None]:
    """SQLSTATE and constraint name of a driver error, for deciding the answer
    only; neither is ever sent to the caller."""
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    cause = getattr(orig, "__cause__", None)
    constraint = getattr(cause, "constraint_name", None) or getattr(
        getattr(orig, "diag", None), "constraint_name", None
    )
    return sqlstate, constraint


async def _view(session: AsyncSession, actor: CurrentUser, service: Service) -> ServiceView:
    names = await _group_names(session, {service.owner_group_id})
    counts = await _counts(session, actor, [service])
    return ServiceView(
        service=service,
        owner_group_name=names.get(service.owner_group_id, ""),
        linked_project_count=counts.get(service.id, 0),
    )


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def _visible_services(actor: CurrentUser) -> Select[tuple[Service]]:
    stmt = select(Service)
    clause = group_visibility_filter(actor, Service.owner_group_id)
    if clause is not None:
        stmt = stmt.where(clause)
    return stmt


async def list_services(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    owner_group_id: uuid.UUID | None,
    limit: int,
    offset: int,
) -> tuple[list[ServiceView], int]:
    """The services whose owner group the caller can reach, by name."""
    stmt = _visible_services(actor)
    if owner_group_id is not None:
        stmt = stmt.where(Service.owner_group_id == owner_group_id)
    total = int(
        (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    )
    rows = list(
        (
            await session.execute(
                stmt.order_by(Service.name, Service.id).limit(limit).offset(offset)
            )
        ).scalars()
    )
    names = await _group_names(session, {row.owner_group_id for row in rows})
    counts = await _counts(session, actor, rows)
    return (
        [
            ServiceView(
                service=row,
                owner_group_name=names.get(row.owner_group_id, ""),
                linked_project_count=counts.get(row.id, 0),
            )
            for row in rows
        ],
        total,
    )


async def get_service(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID
) -> tuple[ServiceView, list[LinkedProjectView]]:
    """One service and the linked projects the caller sees, by name."""
    service = await _visible_service(session, actor, service_id)
    rows = await session.execute(
        select(Project.id, Project.name, Project.slug, Project.group_id, ServiceProject.created_at)
        .join(ServiceProject, ServiceProject.project_id == Project.id)
        .where(
            ServiceProject.service_id == service.id,
            linked_project_scope(
                actor,
                owner_group_id=service.owner_group_id,
                organization_id=service.organization_id,
            ),
        )
        .order_by(Project.name, Project.id)
    )
    projects = [
        LinkedProjectView(id=r[0], name=r[1], slug=r[2], group_id=r[3], linked_at=r[4])
        for r in rows
    ]
    view = await _view(session, actor, service)
    return view, projects


async def service_history(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID, *, limit: int, offset: int
) -> tuple[list[HistoryEntry], int]:
    """Changes of exposure and environment, newest first, from the audit trail."""
    service = await _visible_service(session, actor, service_id)
    stmt = select(AuditLog).where(
        AuditLog.target_table == Service.__tablename__,
        AuditLog.target_id == str(service.id),
        AuditLog.action.in_(("create", "update")),
        or_(AuditLog.diff.has_key("exposure"), AuditLog.diff.has_key("environment")),
    )
    total = int(
        (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    )
    rows = (
        await session.execute(
            stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars()
    return (
        [
            HistoryEntry(
                at=row.created_at,
                action=row.action,
                actor_user_id=row.actor_user_id,
                diff=dict(row.diff or {}),
            )
            for row in rows
        ],
        total,
    )


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


async def _name_taken(
    session: AsyncSession, owner_group_id: uuid.UUID, name: str, *, besides: uuid.UUID | None
) -> bool:
    stmt = select(Service.id).where(Service.owner_group_id == owner_group_id, Service.name == name)
    if besides is not None:
        stmt = stmt.where(Service.id != besides)
    return (await session.execute(stmt)).first() is not None


def _name_conflict(name: str) -> ServiceConflict:
    return ServiceConflict(
        f"the owner group already has a service named {name!r}", type_=CONFLICT_NAME_TAKEN
    )


async def create_service(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    owner_group_id: uuid.UUID,
    name: str,
    owner_team: str | None,
    exposure: str,
    environment: str,
    data_classification: str,
) -> ServiceView:
    group = await _visible_group(session, actor, owner_group_id)
    await _assert_admin(session, actor, group.id)
    if await _name_taken(session, group.id, name, besides=None):
        raise _name_conflict(name)
    bind_audit_team(group.id)
    service = Service(
        # Never from the client: the composite FK holds it to the group's.
        organization_id=group.organization_id,
        owner_group_id=group.id,
        name=name,
        owner_team=owner_team,
        exposure=exposure,
        environment=environment,
        data_classification=data_classification,
    )
    session.add(service)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        if _db_error(exc)[0] == _SQLSTATE_UNIQUE:
            raise _name_conflict(name) from None
        raise
    await session.refresh(service)
    log.info("service.created", service_id=str(service.id), group_id=str(group.id))
    return await _view(session, actor, service)


async def update_service(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    *,
    changes: dict[str, Any],
) -> ServiceView:
    """Apply the fields in *changes* (only those the caller sent)."""
    service = await _visible_service(session, actor, service_id)
    old_owner = service.owner_group_id
    new_owner_group: Group | None = None
    target_id = changes.get("owner_group_id")
    if target_id is not None and target_id != old_owner:
        # Every 404 before any 403: the target group's existence first.
        new_owner_group = await _visible_group(session, actor, target_id)
    await _assert_admin(session, actor, old_owner)
    if new_owner_group is not None:
        await _assert_admin(session, actor, new_owner_group.id)

    final_owner = new_owner_group.id if new_owner_group is not None else old_owner
    new_name = changes.get("name")
    if (new_name is not None and new_name != service.name) or new_owner_group is not None:
        name = new_name if new_name is not None else service.name
        if await _name_taken(session, final_owner, name, besides=service.id):
            raise _name_conflict(name)

    bind_audit_team(old_owner)
    if new_owner_group is not None:
        service.owner_group_id = new_owner_group.id
        service.organization_id = new_owner_group.organization_id
    for field in ("name", "exposure", "environment", "data_classification"):
        value = changes.get(field)
        if value is not None and value != getattr(service, field):
            setattr(service, field, value)
    if "owner_team" in changes and changes["owner_team"] != service.owner_team:
        service.owner_team = changes["owner_team"]
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        sqlstate, constraint = _db_error(exc)
        if sqlstate == _SQLSTATE_UNIQUE:
            raise _name_conflict(str(changes.get("name") or "")) from None
        if sqlstate == _SQLSTATE_CHECK and constraint == "trg_services_owner_scope":
            raise ServiceConflict(
                "a linked project is outside the new owner group's tree; unlink it first",
                type_=CONFLICT_OWNER_MOVE,
            ) from None
        raise
    await session.refresh(service)
    log.info("service.updated", service_id=str(service.id), group_id=str(old_owner))
    return await _view(session, actor, service)


async def link_project(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID, project_id: uuid.UUID
) -> LinkedProjectView:
    service = await _visible_service(session, actor, service_id)
    # The project's existence is answered before anything else about it.
    project = await _readable_project(session, actor, project_id)
    in_tree = await session.execute(
        select(Group.id).where(
            Group.id == project.group_id,
            subtree_scope_filter([service.owner_group_id]),
            Group.organization_id == service.organization_id,
        )
    )
    if in_tree.first() is None:
        raise ServiceProjectNotFound(f"project {project_id} not found")
    await _assert_admin(session, actor, service.owner_group_id)
    if project.archived_at is not None:
        raise ServiceConflict(
            "an archived project cannot be linked; restore it first",
            type_=CONFLICT_PROJECT_ARCHIVED,
        )
    existing = await session.execute(
        select(ServiceProject.id).where(
            ServiceProject.service_id == service.id, ServiceProject.project_id == project.id
        )
    )
    if existing.first() is not None:
        raise ServiceConflict(
            "the project is already linked to this service", type_=CONFLICT_ALREADY_LINKED
        )
    bind_audit_team(service.owner_group_id)
    link = ServiceProject(service_id=service.id, project_id=project.id)
    session.add(link)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        sqlstate, _constraint = _db_error(exc)
        if sqlstate == _SQLSTATE_CHECK:
            # The trigger saw the project outside the tree (a move raced this
            # request): the same answer as a project the caller cannot see.
            log.info("service.link_refused_by_trigger", service_id=str(service_id))
            raise ServiceProjectNotFound(f"project {project_id} not found") from None
        if sqlstate == _SQLSTATE_UNIQUE:
            raise ServiceConflict(
                "the project is already linked to this service", type_=CONFLICT_ALREADY_LINKED
            ) from None
        raise
    await session.refresh(link)
    log.info("service.project_linked", service_id=str(service.id), project_id=str(project.id))
    return LinkedProjectView(
        id=project.id,
        name=project.name,
        slug=project.slug,
        group_id=project.group_id,
        linked_at=link.created_at,
    )


async def unlink_project(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID, project_id: uuid.UUID
) -> None:
    """Remove a link. A link that has gone stale (the project left the tree)
    can still be removed by whoever may read the project."""
    service = await _visible_service(session, actor, service_id)
    try:
        await _readable_project(session, actor, project_id)
    except ServiceProjectNotFound:
        raise ServiceProjectNotFound(f"project {project_id} not found") from None
    link = (
        await session.execute(
            select(ServiceProject).where(
                ServiceProject.service_id == service.id, ServiceProject.project_id == project_id
            )
        )
    ).scalar_one_or_none()
    if link is None:
        raise ServiceProjectNotFound(f"project {project_id} not found")
    await _assert_admin(session, actor, service.owner_group_id)
    bind_audit_team(service.owner_group_id)
    # An ORM delete, so the audit listener records it.
    await session.delete(link)
    await session.commit()
    log.info("service.project_unlinked", service_id=str(service.id), project_id=str(project_id))


__all__ = [
    "CONFLICT_ALREADY_LINKED",
    "CONFLICT_NAME_TAKEN",
    "CONFLICT_OWNER_MOVE",
    "CONFLICT_PROJECT_ARCHIVED",
    "HistoryEntry",
    "LinkedProjectView",
    "ServiceCatalogError",
    "ServiceConflict",
    "ServiceForbidden",
    "ServiceGroupNotFound",
    "ServiceNotFound",
    "ServiceProjectNotFound",
    "ServiceView",
    "create_service",
    "get_service",
    "link_project",
    "linked_project_scope",
    "list_services",
    "service_history",
    "unlink_project",
    "update_service",
]
