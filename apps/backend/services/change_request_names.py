# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The names behind the ids of policy change requests, for one page of them.

A request is visible by the group stored on it. What it points at can have
moved since, so each name is looked up with the rule of the API that already
shows it, and left out where that API would answer 404 or 403:

* a group's by ``GET /v1/groups/{id}``;
* a project's by ``GET /v1/projects/{id}``;
* a service's by ``GET /v1/services/{id}``, which exists only while services
  are switched on;
* the requester's by ``GET /v1/groups/{id}/members`` of the request's group:
  the reader is a developer or more, and the requester is a member there.

One statement per kind of thing on the page, whatever the number of requests.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass

from sqlalchemy import exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import group_visibility_filter, team_scope_filter
from core.config import group_cascade_enabled, services_enabled
from core.security import CurrentUser, _has_at_least
from models import Project, User
from models.auth import Group, Membership
from models.change_request import ChangeRequest
from models.service import Service
from schemas.change_request import ChangeRequestOut

_PROJECT_KINDS = frozenset({"not_applicable", "baseline_key", "source_match"})
_SERVICE_KINDS = frozenset({"service_attribute", "service_link"})


@dataclass(frozen=True, slots=True)
class ChangeRequestNames:
    """Null where there is no such thing or the reader may not see its name."""

    target_name: str | None = None
    target_project_name: str | None = None
    requested_by_name: str | None = None


def _linked_project_id(row: ChangeRequest) -> uuid.UUID | None:
    if row.target_kind != "service_link":
        return None
    try:
        return uuid.UUID(str(row.payload.get("project_id")))
    except ValueError:
        return None


async def _group_names(
    session: AsyncSession, actor: CurrentUser, ids: set[uuid.UUID]
) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    stmt = select(Group.id, Group.name).where(Group.id.in_(ids))
    visible = group_visibility_filter(actor, Group.id)
    if visible is not None:
        stmt = stmt.where(visible)
    return {id_: name for id_, name in (await session.execute(stmt)).all()}


async def _project_names(
    session: AsyncSession, actor: CurrentUser, ids: set[uuid.UUID]
) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    stmt = select(Project.id, Project.name).where(Project.id.in_(ids), team_scope_filter(actor))
    return {id_: name for id_, name in (await session.execute(stmt)).all()}


async def _service_names(
    session: AsyncSession, actor: CurrentUser, ids: set[uuid.UUID]
) -> dict[uuid.UUID, str]:
    if not ids or not services_enabled():
        return {}
    stmt = select(Service.id, Service.name).where(Service.id.in_(ids))
    visible = group_visibility_filter(actor, Service.owner_group_id)
    if visible is not None:
        stmt = stmt.where(visible)
    return {id_: name for id_, name in (await session.execute(stmt)).all()}


async def _requester_names(
    session: AsyncSession, actor: CurrentUser, rows: Sequence[ChangeRequest]
) -> dict[uuid.UUID, str]:
    """By request id: the requester's full name, or their address without one."""
    ids = [
        row.id for row in rows if row.group_id is not None and row.requested_by_user_id is not None
    ]
    if not ids or not _has_at_least(actor.role, "developer"):
        return {}
    # A member of the group itself or, with the cascade, of a group above it.
    reaches = Membership.group_id == Group.id
    if group_cascade_enabled():
        reaches = or_(reaches, Membership.group_id == func.any(Group.path))
    stmt = (
        select(ChangeRequest.id, func.coalesce(func.nullif(User.full_name, ""), User.email))
        .join(User, User.id == ChangeRequest.requested_by_user_id)
        .join(Group, Group.id == ChangeRequest.group_id)
        .where(
            ChangeRequest.id.in_(ids),
            exists().where(Membership.user_id == User.id, reaches).correlate(User, Group),
        )
    )
    visible = group_visibility_filter(actor, ChangeRequest.group_id)
    if visible is not None:
        stmt = stmt.where(visible)
    return {id_: name for id_, name in (await session.execute(stmt)).all()}


async def names_of(
    session: AsyncSession, actor: CurrentUser, rows: Sequence[ChangeRequest]
) -> dict[uuid.UUID, ChangeRequestNames]:
    """The names of *rows* that *actor* may read, by request id."""
    linked = {row.id: _linked_project_id(row) for row in rows}
    projects = {row.target_id for row in rows if row.target_kind in _PROJECT_KINDS}
    projects |= {id_ for id_ in linked.values() if id_ is not None}
    services = {row.target_id for row in rows if row.target_kind in _SERVICE_KINDS}
    # An organization-wide request targets the organization, which the reader
    # knows; it has no name here.
    groups = {
        row.target_id
        for row in rows
        if row.target_kind not in _PROJECT_KINDS | _SERVICE_KINDS | {"org_setting"}
        and row.group_id is not None
    }
    group_names = await _group_names(session, actor, groups)
    project_names = await _project_names(session, actor, projects)
    service_names = await _service_names(session, actor, services)
    requesters = await _requester_names(session, actor, rows)

    def target(row: ChangeRequest) -> str | None:
        if row.target_kind in _PROJECT_KINDS:
            return project_names.get(row.target_id)
        if row.target_kind in _SERVICE_KINDS:
            return service_names.get(row.target_id)
        return group_names.get(row.target_id)

    out: dict[uuid.UUID, ChangeRequestNames] = {}
    for row in rows:
        project_id = linked[row.id]
        out[row.id] = ChangeRequestNames(
            target_name=target(row),
            target_project_name=project_names.get(project_id) if project_id else None,
            requested_by_name=requesters.get(row.id),
        )
    return out


async def change_requests_out(
    session: AsyncSession, actor: CurrentUser, rows: Sequence[ChangeRequest]
) -> list[ChangeRequestOut]:
    """*rows* as the API answers them, with the names *actor* may read."""
    names = await names_of(session, actor, rows)
    return [
        ChangeRequestOut.model_validate(row).model_copy(update=asdict(names[row.id]))
        for row in rows
    ]


__all__ = ["ChangeRequestNames", "change_requests_out", "names_of"]
