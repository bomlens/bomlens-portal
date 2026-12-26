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
from sqlalchemy import Select, and_, exists, func, literal, or_, select, union_all
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from core.audit import bind_audit_team, get_audit_context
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
from services import service_attribute_changes as attr_changes
from services import service_link_changes as link_changes
from services.group_role import GROUP_ADMIN_ROLES
from services.group_service import effective_role_at, subtree_scope_filter
from services.policy_change_gate import WriteResult

log = structlog.get_logger("service_catalog")

#: Problem types of the 409 answers, one per state.
CONFLICT_NAME_TAKEN = "https://docs.trustedoss.io/errors/service-name-taken"
CONFLICT_ALREADY_LINKED = "https://docs.trustedoss.io/errors/service-project-already-linked"
CONFLICT_PROJECT_ARCHIVED = "https://docs.trustedoss.io/errors/service-project-archived"
CONFLICT_OWNER_MOVE = "https://docs.trustedoss.io/errors/service-owner-move-leaves-link"
CONFLICT_OWNER_MOVE_LOWERS_TIER = (
    "https://docs.trustedoss.io/errors/service-owner-move-lowers-service-tier"
)
CONFLICT_ORGANIZATION_MOVE = "https://docs.trustedoss.io/errors/service-organization-move-refused"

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

    def __init__(
        self, message: str, *, type_: str, extensions: dict[str, Any] | None = None
    ) -> None:
        super().__init__(message)
        self.type_ = type_
        self.extensions = extensions or {}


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
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID, *, lock: bool = False
) -> Service:
    """The service if the caller can reach its owner group, else 404.

    One query with the visibility filter in it, so a missing and a hidden
    service take the same path. With *lock* the row is read ``FOR UPDATE``:
    every write takes it first and decides everything else (visibility, grade,
    state) on the locked row, so a concurrent owner move either waits for the
    write or is seen by it. A row changed while this waited is re-checked
    against the filter by the database and drops out if it no longer passes.
    """
    stmt = _visible_services(actor).where(Service.id == service_id)
    if lock:
        stmt = stmt.with_for_update(of=Service)
    stmt = stmt.execution_options(populate_existing=True)
    service = (await session.execute(stmt)).scalar_one_or_none()
    if service is None:
        raise ServiceNotFound(f"service {service_id} not found")
    return service


async def _visible_group(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> Group:
    group = await session.get(Group, group_id)
    if group is None or not await can_access_group(session, actor, group_id):
        raise ServiceGroupNotFound(f"group {group_id} not found")
    return group


async def _readable_project(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, *, lock: bool = False
) -> Project:
    """The project if the caller may read it, archived or not; else 404.

    With *lock* the row is read ``FOR SHARE``, so archiving or moving the
    project waits for the link being written, and a change that committed
    while this waited is what the caller is judged against.
    """
    stmt = select(Project).where(Project.id == project_id, team_scope_filter(actor))
    if lock:
        stmt = stmt.with_for_update(read=True, of=Project)
    stmt = stmt.execution_options(populate_existing=True)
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


async def visible_services_of_project(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> list[Service]:
    """The services *actor* can see that hold *project_id* as a linked project
    now, by name (stage 3 plan, revision 1: a finding's tier for a service
    names only services the caller can see).

    The same two filters as the service detail: the service is visible
    (:func:`_visible_services`) and the link is not stale for this caller
    (:func:`linked_project_scope`), so a service the caller cannot see, a
    project moved out of the owner group's tree, another organization's
    service and an archived project all leave nothing. Two statements
    whatever the number of services; one when the project has no visible
    link. The caller has authorized the project already.
    """
    candidates = list(
        (
            await session.execute(
                _visible_services(actor)
                .join(ServiceProject, ServiceProject.service_id == Service.id)
                .where(ServiceProject.project_id == project_id)
                .order_by(Service.name, Service.id)
            )
        ).scalars()
    )
    if not candidates:
        return []
    checks = [
        select(literal(service.id, PG_UUID(as_uuid=True)).label("service_id")).where(
            exists(
                select(literal(1)).where(
                    Project.id == project_id,
                    linked_project_scope(
                        actor,
                        owner_group_id=service.owner_group_id,
                        organization_id=service.organization_id,
                    ),
                )
            )
        )
        for service in candidates
    ]
    kept = set((await session.execute(union_all(*checks))).scalars())
    return [service for service in candidates if service.id in kept]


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
    """Changes of exposure and environment, newest first, from the audit trail.

    A row is bound to the group that owned the service when it was written.
    After an owner move the earlier rows belong to the old group, so only a
    caller who can reach that group gets them; the filter runs before the
    count and the paging. Who made a change is shown only to a Team Admin of
    the current owner group or a super admin (``actor_user_id`` is None for
    everyone else).
    """
    service = await _visible_service(session, actor, service_id)
    stmt = select(AuditLog).where(
        AuditLog.target_table == Service.__tablename__,
        AuditLog.target_id == str(service.id),
        AuditLog.action.in_(("create", "update")),
        or_(AuditLog.diff.has_key("exposure"), AuditLog.diff.has_key("environment")),
    )
    bound = group_visibility_filter(actor, AuditLog.group_id)
    if bound is not None:
        stmt = stmt.where(bound)
    show_actor = await _role_at(session, actor, service.owner_group_id) in GROUP_ADMIN_ROLES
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
                actor_user_id=row.actor_user_id if show_actor else None,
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


async def _recompute_after_link_change(session: AsyncSession, project_ids: list[uuid.UUID]) -> None:
    """Unit 3-14: a link that goes takes its service's deployment raise with
    it, and one that comes brings it, at the next recompute, sent once the
    transaction commits."""
    from services.deployment_records import request_recompute_after_link_change

    await request_recompute_after_link_change(session, project_ids)


def _in_structural_tree(owner_group_id: uuid.UUID, organization_id: uuid.UUID) -> Any:
    """The projects whose group is the owner group or below it by the stored
    path, in the same organization: the 0119 triggers' rule. Unlike
    :func:`linked_project_scope` it does not follow ``GROUP_CASCADE_ENABLED``,
    so turning the cascade off never makes a link look stale here."""
    return Project.group_id.in_(
        select(Group.id).where(
            Group.organization_id == organization_id,
            or_(Group.id == owner_group_id, Group.path.contains([owner_group_id])),
        )
    )


async def _prune_stale_links(session: AsyncSession, service: Service) -> int:
    """Delete, through the ORM, the links whose project is already outside the
    owner group's tree or organization.

    Such a link is invisible to every read and would only make the owner move
    fail with a conflict the caller cannot explain. Runs inside the move's
    transaction, before the move, with the old owner group bound for audit.
    """
    stale = (
        (
            await session.execute(
                select(ServiceProject)
                .join(Project, Project.id == ServiceProject.project_id)
                .where(
                    ServiceProject.service_id == service.id,
                    ~_in_structural_tree(service.owner_group_id, service.organization_id),
                )
            )
        )
        .scalars()
        .all()
    )
    for link in stale:
        await session.delete(link)
    await _recompute_after_link_change(session, [link.project_id for link in stale])
    if stale:
        # Flushed now: the unit of work would send the service's UPDATE
        # before these DELETEs, and the owner scope trigger would still see
        # the stale links.
        await session.flush()
    return len(stale)


def _arrival_audit_row(
    service: Service, *, old_owner: uuid.UUID, old_organization: uuid.UUID
) -> AuditLog:
    """An audit row bound to the new owner group, so its trail shows the
    service arriving. The update row itself stays bound to the old group."""
    ctx = get_audit_context()
    actor_id = ctx.get("user_id")
    return AuditLog(
        actor_user_id=uuid.UUID(str(actor_id)) if actor_id else None,
        group_id=service.owner_group_id,
        action="service.moved_in",
        target_table=Service.__tablename__,
        target_id=str(service.id),
        request_id=ctx.get("request_id"),
        ip=ctx.get("ip"),
        user_agent=ctx.get("user_agent"),
        diff={
            "owner_group_id": str(service.owner_group_id),
            "organization_id": str(service.organization_id),
            "previous_owner_group_id": str(old_owner),
            "previous_organization_id": str(old_organization),
        },
    )


async def update_service(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    *,
    changes: dict[str, Any],
    justification: str | None = None,
) -> ServiceView | WriteResult:
    """Apply the fields in *changes* (only those the caller sent), or open the
    change request the organization asks for (D3-9,
    :mod:`services.service_attribute_changes`).

    A write that sets exposure or environment, or names an owner group, takes
    the organization row before the service row (the lock order of every
    policy write, and of a decision that reads the service). When the
    organization asks for approval the caller is read again under the
    organization's lock and once more under the service's.
    """
    if not attr_changes.touches_attributes(changes) and changes.get("owner_group_id") is None:
        return await _update_service(session, actor, service_id, changes=changes, gate=None)
    # 404 before any lock; the organization read here is checked again on
    # the locked service row.
    peek = await _visible_service(session, actor, service_id)
    try:
        gate = await attr_changes.open_gate(session, actor, peek.organization_id)
        return await _update_service(
            session,
            actor,
            service_id,
            changes=changes,
            gate=gate,
            justification=justification,
        )
    except DBAPIError as exc:
        await session.rollback()
        raise attr_changes.busy(exc) from exc


async def _update_service(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    *,
    changes: dict[str, Any],
    gate: attr_changes.ServiceGate | None,
    justification: str | None = None,
) -> ServiceView | WriteResult:
    if gate is not None and gate.gated:
        if gate.principal is None:
            raise ServiceNotFound(f"service {service_id} not found")
        actor = gate.principal
    service = await _visible_service(session, actor, service_id, lock=True)
    if gate is not None and service.organization_id != gate.organization_id:
        # Moved to another organization between the read and the lock.
        raise attr_changes.moved_while_waiting()
    if gate is not None and gate.gated:
        # An owner move or a role change committed while this waited for the
        # service: the caller is judged as they are now, on the group the
        # locked row names.
        actor = await _caller_under_service_lock(session, actor, service_id)
    old_owner = service.owner_group_id
    old_organization = service.organization_id
    new_owner_group: Group | None = None
    target_id = changes.get("owner_group_id")
    if target_id is not None and target_id != old_owner:
        # Every 404 before any 403: the target group's existence first.
        new_owner_group = await _visible_group(session, actor, target_id)
    await _assert_admin(session, actor, old_owner)
    if new_owner_group is not None:
        await _assert_admin(session, actor, new_owner_group.id)

    if new_owner_group is not None and new_owner_group.organization_id != old_organization:
        assert gate is not None  # an owner move always opens the gate
        await _refuse_organization_move(session, gate, service)
    if new_owner_group is not None and gate is not None and gate.gated:
        await _refuse_lowering_owner_move(session, actor, service, new_owner_group)

    final_owner = new_owner_group.id if new_owner_group is not None else old_owner
    new_name = changes.get("name")
    if (new_name is not None and new_name != service.name) or new_owner_group is not None:
        name = new_name if new_name is not None else service.name
        if await _name_taken(session, final_owner, name, besides=service.id):
            raise _name_conflict(name)

    changed = attr_changes.attribute_changes(service, changes) if gate is not None else {}
    if gate is not None and gate.gated and changed:
        requested = await attr_changes.request_if_asked(
            session,
            actor,
            gate,
            service,
            changed,
            other_fields_change=_other_fields_change(service, changes, new_owner_group),
            linked=await attr_changes.linked_reach(session, service.id),
            justification=justification,
        )
        if requested is not None:
            return requested

    bind_audit_team(old_owner)
    if new_owner_group is not None:
        pruned = await _prune_stale_links(session, service)
        if pruned:
            log.info("service.stale_links_pruned", service_id=str(service.id), count=pruned)
        service.owner_group_id = new_owner_group.id
        service.organization_id = new_owner_group.organization_id
    for field in ("name", "exposure", "environment", "data_classification"):
        value = changes.get(field)
        if value is not None and value != getattr(service, field):
            setattr(service, field, value)
    if "owner_team" in changes and changes["owner_team"] != service.owner_team:
        service.owner_team = changes["owner_team"]
    try:
        await session.flush()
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
    if new_owner_group is not None:
        await attr_changes.follow_owner(session, service.id, new_owner_group.id)
        session.add(
            _arrival_audit_row(service, old_owner=old_owner, old_organization=old_organization)
        )
        await session.flush()
    if gate is not None and changed:
        await attr_changes.applied(session, gate)
    # The answer is built while the row is still locked, then committed.
    await session.refresh(service)
    view = await _view(session, actor, service)
    await session.commit()
    log.info("service.updated", service_id=str(service.id), group_id=str(old_owner))
    return view


async def _caller_under_service_lock(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID
) -> CurrentUser:
    """The caller read again with the service row held, or 404 when they are
    gone, inactive or no longer see the service."""
    fresh = await attr_changes.principal_after_lock(session, actor)
    if fresh is None:
        raise ServiceNotFound(f"service {service_id} not found")
    await _visible_service(session, fresh, service_id)
    return fresh


async def _refuse_organization_move(
    session: AsyncSession, gate: attr_changes.ServiceGate, service: Service
) -> None:
    """A move to another organization leaves the source organization's
    approval behind: refused while it asks for approval, and while any
    request on the service waits (it could not be decided there)."""
    if gate.gated:
        raise ServiceConflict(
            "the organization asks for approval of policy changes; a service cannot move to "
            "another organization while it does",
            type_=CONFLICT_ORGANIZATION_MOVE,
        )
    if await attr_changes.pending_requests(session, service.id):
        raise ServiceConflict(
            "a change request on this service is waiting; withdraw or decide it before moving "
            "the service to another organization",
            type_=CONFLICT_ORGANIZATION_MOVE,
        )


async def _refuse_lowering_owner_move(
    session: AsyncSession, actor: CurrentUser, service: Service, new_owner_group: Group
) -> None:
    """An owner move can change which links the reads count: with the group
    cascade off, moving the owner to a parent leaves the links of the old
    owner's projects stale, and a project keeps only its lower services.
    Refused while the organization asks for approval, in the shape of the
    group move refusal (PR #858 final review). Only the projects the caller
    may read are named; the count covers all of them, as it always did."""
    lowering = await link_changes.owner_move_lowering(
        session, service, new_owner_group.id, new_owner_group.organization_id
    )
    if lowering.project_count:
        ids = [item.project_id for item in lowering.projects]
        readable = set(
            (
                await session.execute(
                    select(Project.id).where(Project.id.in_(ids), team_scope_filter(actor))
                )
            ).scalars()
        )
        raise ServiceConflict(
            f"the move would lower the service tier of {lowering.project_count} project(s) "
            "(archived ones included) while the organization asks for approval; "
            "unlink them through a change request first",
            type_=CONFLICT_OWNER_MOVE_LOWERS_TIER,
            extensions={
                "reason": "service_tier_lowered",
                "lowered_services": list(lowering.service_names),
                "lowered_project_count": lowering.project_count,
                "lowered_projects": link_changes.lowered_projects_payload(
                    item for item in lowering.projects if item.project_id in readable
                ),
            },
        )


def _other_fields_change(
    service: Service, changes: dict[str, Any], new_owner_group: Group | None
) -> bool:
    """Whether the write changes anything besides exposure and environment."""
    if new_owner_group is not None:
        return True
    for field in ("name", "data_classification"):
        value = changes.get(field)
        if value is not None and value != getattr(service, field):
            return True
    return "owner_team" in changes and changes["owner_team"] != service.owner_team


async def _link_gate(
    session: AsyncSession, actor: CurrentUser, service_id: uuid.UUID
) -> attr_changes.ServiceGate:
    """The organization held for a link or unlink, in every mode.

    The setting is read under the organization's lock, never before it: a
    setting read as ``off`` without the lock could be switched on, or the
    service moved to an organization that asks for approval, while the
    write waits for the service row, and the write would then apply with
    no gate (PR #858 final review). The 404 of a hidden service comes first.
    """
    peek = await _visible_service(session, actor, service_id)
    return await attr_changes.open_gate(session, actor, peek.organization_id)


async def _gated_service(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    gate: attr_changes.ServiceGate,
) -> tuple[Service, CurrentUser]:
    """The service locked for a link or unlink, and the caller to judge:
    under a gated organization, read again with the service row held. A
    service now in another organization than the one locked is answered as
    busy (the caller retries and locks the right one)."""
    if gate.gated:
        if gate.principal is None:
            raise ServiceNotFound(f"service {service_id} not found")
        actor = gate.principal
    service = await _visible_service(session, actor, service_id, lock=True)
    if service.organization_id != gate.organization_id:
        raise attr_changes.moved_while_waiting()
    if gate.gated:
        actor = await _caller_under_service_lock(session, actor, service_id)
    return service, actor


async def link_project(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    project_id: uuid.UUID,
    *,
    justification: str | None = None,
) -> LinkedProjectView | WriteResult:
    """Link a project, or open the ``service_link`` request the organization
    asks for when the link lowers the project's effective service tier
    (:mod:`services.service_link_changes`)."""
    try:
        gate = await _link_gate(session, actor, service_id)
        return await _link_project(
            session, actor, service_id, project_id, gate=gate, justification=justification
        )
    except DBAPIError as exc:
        await session.rollback()
        raise attr_changes.busy(exc) from exc


async def _link_project(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    project_id: uuid.UUID,
    *,
    gate: attr_changes.ServiceGate,
    justification: str | None = None,
) -> LinkedProjectView | WriteResult:
    service, actor = await _gated_service(session, actor, service_id, gate)
    # The project's existence is answered before anything else about it, on
    # the row locked against archiving and moving.
    project = await _readable_project(session, actor, project_id, lock=True)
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
    requested = await link_changes.request_if_lowered(
        session, actor, gate, service, project, link_changes.LINK, justification=justification
    )
    if requested is not None:
        return requested
    bind_audit_team(service.owner_group_id)
    link = ServiceProject(service_id=service.id, project_id=project.id)
    session.add(link)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        sqlstate, _constraint = _db_error(exc)
        if sqlstate == _SQLSTATE_CHECK:
            # The trigger saw the project outside the tree: the same answer
            # as a project the caller cannot see.
            log.info("service.link_refused_by_trigger", service_id=str(service_id))
            raise ServiceProjectNotFound(f"project {project_id} not found") from None
        if sqlstate == _SQLSTATE_UNIQUE:
            raise ServiceConflict(
                "the project is already linked to this service", type_=CONFLICT_ALREADY_LINKED
            ) from None
        raise
    await _recompute_after_link_change(session, [project_id])
    await session.refresh(link)
    linked = LinkedProjectView(
        id=project.id,
        name=project.name,
        slug=project.slug,
        group_id=project.group_id,
        linked_at=link.created_at,
    )
    await session.commit()
    log.info("service.project_linked", service_id=str(service_id), project_id=str(project_id))
    return linked


async def unlink_project(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    project_id: uuid.UUID,
    *,
    justification: str | None = None,
) -> WriteResult | None:
    """Remove a link, or open the ``service_link`` request the organization
    asks for when the unlink lowers the project's effective service tier."""
    try:
        gate = await _link_gate(session, actor, service_id)
        return await _unlink_project(
            session, actor, service_id, project_id, gate=gate, justification=justification
        )
    except DBAPIError as exc:
        await session.rollback()
        raise attr_changes.busy(exc) from exc


async def _unlink_project(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    project_id: uuid.UUID,
    *,
    gate: attr_changes.ServiceGate,
    justification: str | None = None,
) -> WriteResult | None:
    """Remove a link the caller can see.

    The grade is checked before the link is looked up, so 403 and 404 say
    nothing about which links exist. A link the caller would not see in the
    detail (the project hidden from them, or outside the owner group's tree or
    organization now) answers 404 like a link that is not there; an owner move
    removes the stale ones.
    """
    service, actor = await _gated_service(session, actor, service_id, gate)
    await _assert_admin(session, actor, service.owner_group_id)
    visible = and_(
        team_scope_filter(actor),
        Project.group_id.in_(
            select(Group.id).where(
                subtree_scope_filter([service.owner_group_id]),
                Group.organization_id == service.organization_id,
            )
        ),
    )
    link = (
        await session.execute(
            select(ServiceProject)
            .join(Project, Project.id == ServiceProject.project_id)
            .where(
                ServiceProject.service_id == service.id,
                ServiceProject.project_id == project_id,
                visible,
            )
        )
    ).scalar_one_or_none()
    if link is None:
        raise ServiceProjectNotFound(f"project {project_id} not found")
    if gate.gated:
        project = await _readable_project(session, actor, project_id, lock=True)
        requested = await link_changes.request_if_lowered(
            session,
            actor,
            gate,
            service,
            project,
            link_changes.UNLINK,
            justification=justification,
        )
        if requested is not None:
            return requested
    bind_audit_team(service.owner_group_id)
    # An ORM delete, so the audit listener records it.
    await session.delete(link)
    await _recompute_after_link_change(session, [project_id])
    await session.commit()
    log.info("service.project_unlinked", service_id=str(service_id), project_id=str(project_id))
    return None


__all__ = [
    "CONFLICT_ALREADY_LINKED",
    "CONFLICT_NAME_TAKEN",
    "CONFLICT_ORGANIZATION_MOVE",
    "CONFLICT_OWNER_MOVE",
    "CONFLICT_OWNER_MOVE_LOWERS_TIER",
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
    "visible_services_of_project",
]
