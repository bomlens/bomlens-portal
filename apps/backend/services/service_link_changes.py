# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Linking and unlinking a project as policy changes (D3-9, ``service_link``).

A project's effective service tier is the most urgent tier the priority read
shows for it: one per linked service, or the stored tier (both attributes
unknown) when no service is linked
(:func:`services.finding_priority.service_set_change_lowers_priority`). A
link or an unlink can lower it: linking a project that has no service to an
internal, non-production one, or unlinking it from the only exposed service
it has. Without a request, a Team Admin could create a low-ranked service,
link another service's projects to it and unlink them there, and the
``service_attribute`` approval would never be asked.

* Under ``off`` nothing changes: a link or unlink applies as before, without
  the organization's lock.
* Under ``loosening_only`` or ``all`` the organization row is locked first,
  and a link or unlink that lowers the project's effective tier opens a
  ``service_link`` request (202, the shape of the other policy writes) and
  changes nothing. One that does not lower applies directly, under ``all``
  too: what the organization asks approval for is a lowered tier, and a link
  that lowers nothing is not one. Creating a service changes no project and
  stays direct.
* The request's target is the service (``target_id``) and the project
  (``target_key``), so one pending request per link. Its group is the
  service's owner group, and requester and decider need Team Admin of it
  now, as a direct link does (:func:`services.service_attribute_changes.
  service_authority`, judged with the service row locked). An owner move
  re-points it like a ``service_attribute`` request.
* The payload records the project's service contexts before and after as
  ``exposure/environment`` labels, never the other services' ids, which the
  requester may not see. The applier changes nothing unless the project
  still has the recorded ``previous`` contexts, besides the revision check,
  and re-checks the link itself (tree, archive, an existing link) with the
  service and the project locked.

Importing this module registers the ``service_link`` applier.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, NamedTuple

import structlog
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.config import services_enabled
from core.security import CurrentUser
from models import Project
from models.auth import Group
from models.change_request import ChangeRequest
from models.service import Service, ServiceProject
from services import change_request_service as crs
from services import service_attribute_changes as attr_changes
from services.finding_priority import ServiceContext, service_set_change_lowers_priority
from services.group_service import subtree_scope_filter
from services.policy_change_gate import (
    REQUESTED,
    FieldLoosening,
    Judgment,
    WriteResult,
    recheck_revision,
    refuse_unless_requests_enabled,
)

log = structlog.get_logger("service_link_changes")

SERVICE_LINK = attr_changes.SERVICE_LINK
LINK = "link"
UNLINK = "unlink"
ACTIONS: tuple[str, ...] = (LINK, UNLINK)

#: The field a loosened entry names: the project's service contexts.
CONTEXTS_FIELD = "service_contexts"

#: Projects a refused move names; the count is always complete.
LOWERED_LIST_LIMIT = 100


def label(context: ServiceContext) -> str:
    exposure, environment = context
    return f"{exposure}/{environment}"


def labels(contexts: Iterable[ServiceContext]) -> list[str]:
    """The contexts as sorted ``exposure/environment`` labels; empty for a
    project with no service."""
    return sorted({label(context) for context in contexts})


async def project_contexts(
    session: AsyncSession, project_id: uuid.UUID
) -> list[tuple[uuid.UUID, ServiceContext]]:
    """Each service the project is linked to, with its context, leaving out
    a stale link (the project outside the service's organization or owner
    tree now), which no read shows.

    The owner tree is :func:`subtree_scope_filter`, the predicate every read
    uses (:func:`services.service_catalog.linked_project_scope`), so the
    gate follows ``GROUP_CASCADE_ENABLED`` as the reads do: with the cascade
    off, only a project of the owner group itself counts."""
    rows = (
        await session.execute(
            select(
                Service.id,
                Service.owner_group_id,
                Service.exposure,
                Service.environment,
                Project.group_id,
            )
            .join(ServiceProject, ServiceProject.service_id == Service.id)
            .join(Project, Project.id == ServiceProject.project_id)
            .join(Group, Group.id == Project.group_id)
            .where(
                ServiceProject.project_id == project_id,
                Group.organization_id == Service.organization_id,
            )
        )
    ).all()
    in_tree: dict[uuid.UUID, bool] = {}
    for row in rows:
        if row.owner_group_id not in in_tree:
            found = await session.execute(
                select(Group.id).where(
                    Group.id == row.group_id, subtree_scope_filter([row.owner_group_id])
                )
            )
            in_tree[row.owner_group_id] = found.first() is not None
    return [
        (row.id, (row.exposure, row.environment)) for row in rows if in_tree[row.owner_group_id]
    ]


async def owner_move_lowering(
    session: AsyncSession,
    service: Service,
    new_owner_id: uuid.UUID,
    new_organization_id: uuid.UUID,
) -> ReparentLowering:
    """What moving *service* to *new_owner_id* does to the effective service
    tier of its linked projects, archived ones included: a restored project
    is read with the links it has then.

    Before: the project's contexts as the gate counts them now
    (:func:`project_contexts`). After: the same without this service, plus
    this service when the project is in the new owner's tree by
    :func:`subtree_scope_filter` (so ``GROUP_CASCADE_ENABLED`` counts as for
    reads) and the link survives the move, which prunes links outside the
    old owner's stored tree. The same lowering test as the link gate."""
    rows = (
        await session.execute(
            select(Project.id, Project.group_id, Project.archived_at.is_not(None).label("archived"))
            .join(ServiceProject, ServiceProject.project_id == Project.id)
            .where(ServiceProject.service_id == service.id)
            .order_by(Project.id)
        )
    ).all()
    lowered: list[LoweredProject] = []
    for row in rows:
        linked = await project_contexts(session, row.id)
        before = {context for _service_id, context in linked}
        after = {context for service_id, context in linked if service_id != service.id}
        counted_after = await session.execute(
            select(Group.id).where(
                Group.id == row.group_id,
                subtree_scope_filter([new_owner_id]),
                Group.organization_id == new_organization_id,
                (Group.id == service.owner_group_id)
                | Group.path.contains([service.owner_group_id]),
            )
        )
        if counted_after.first() is not None:
            after.add((service.exposure, service.environment))
        if service_set_change_lowers_priority(before, after):
            lowered.append(LoweredProject(row.id, row.archived))
    return ReparentLowering(
        projects=tuple(lowered), service_names=(service.name,) if lowered else ()
    )


class LoweredProject(NamedTuple):
    """A project whose effective service tier a move lowers."""

    project_id: uuid.UUID
    archived: bool


def lowered_projects_payload(projects: Iterable[LoweredProject]) -> list[dict[str, Any]]:
    """The projects as a refusal names them, at most :data:`LOWERED_LIST_LIMIT`."""
    return [
        {"project_id": str(item.project_id), "archived": item.archived}
        for item in list(projects)[:LOWERED_LIST_LIMIT]
    ]


@dataclass(frozen=True)
class ReparentLowering:
    """The projects of a moved subtree, archived or not, whose effective
    service tier the move lowers, and the services whose links make it so, by name."""

    projects: tuple[LoweredProject, ...] = ()
    service_names: tuple[str, ...] = ()

    @property
    def project_count(self) -> int:
        return len(self.projects)


async def reparent_lowering(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID,
    new_parent_id: uuid.UUID | None,
    new_parent_path: Sequence[uuid.UUID] | None,
) -> ReparentLowering:
    """What moving *group_id* under *new_parent_id* does to service tiers.

    A move changes the paths of the moved subtree only, and a link counts
    when its project is in the service's owner tree
    (:func:`services.group_service.in_subtree`, the in-memory form of the
    reads' predicate). So only the subtree's projects can change: a
    link the move leaves outside its owner tree stops counting, one it
    brings back in counts again. Each project's contexts before and after
    go through the link gate's own test
    (:func:`services.finding_priority.service_set_change_lowers_priority`).
    """
    from services.group_service import in_subtree
    from services.policy_loosening_preview import _projects_in, _subtree, moved_path

    subtree = await _subtree(session, group_id)
    projects = await _projects_in(session, list(subtree))
    if not projects:
        return ReparentLowering()
    group_of = dict(projects)
    links = (
        await session.execute(
            select(
                ServiceProject.project_id,
                Service.name,
                Service.owner_group_id,
                Service.exposure,
                Service.environment,
            )
            .join(Service, Service.id == ServiceProject.service_id)
            .where(
                ServiceProject.project_id.in_(list(group_of)),
                Service.organization_id == organization_id,
            )
        )
    ).all()
    archived = set(
        (
            await session.execute(
                select(Project.id).where(
                    Project.id.in_(list({link.project_id for link in links})),
                    Project.archived_at.is_not(None),
                )
            )
        ).scalars()
    )
    by_project: dict[uuid.UUID, list[Any]] = {}
    for link in links:
        by_project.setdefault(link.project_id, []).append(link)
    lowered: list[LoweredProject] = []
    names: set[str] = set()
    for project_id, project_links in by_project.items():
        project_group = group_of[project_id]
        before_path = subtree[project_group]
        after_path = moved_path(before_path, group_id, new_parent_path, new_parent_id)
        counted_before = {
            link
            for link in project_links
            if in_subtree(project_group, before_path, link.owner_group_id)
        }
        counted_after = {
            link
            for link in project_links
            if in_subtree(project_group, after_path, link.owner_group_id)
        }
        if service_set_change_lowers_priority(
            {(link.exposure, link.environment) for link in counted_before},
            {(link.exposure, link.environment) for link in counted_after},
        ):
            lowered.append(LoweredProject(project_id, project_id in archived))
            names.update(link.name for link in counted_before ^ counted_after)
    return ReparentLowering(projects=tuple(sorted(lowered)), service_names=tuple(sorted(names)))


def contexts_after(
    action: str,
    service: Service,
    linked: list[tuple[uuid.UUID, ServiceContext]],
) -> tuple[set[ServiceContext], set[ServiceContext]]:
    """The project's contexts before and after linking or unlinking *service*."""
    before = {context for _service_id, context in linked}
    if action == LINK:
        return before, before | {(service.exposure, service.environment)}
    return before, {context for service_id, context in linked if service_id != service.id}


def judge(
    service: Service,
    project: Project,
    before: set[ServiceContext],
    after: set[ServiceContext],
) -> Judgment:
    """A loosening when the project's effective service tier goes down."""
    lowers = service_set_change_lowers_priority(before, after)
    loosened = (
        (
            FieldLoosening(
                project.group_id,
                CONTEXTS_FIELD,
                labels(before),
                labels(after),
                project_id=project.id,
            ),
        )
        if lowers
        else ()
    )
    return Judgment(
        classification="loosening" if lowers else "other",
        loosened=loosened,
        loosened_count=len(loosened),
        affected_project_count=1,
        loosened_project_count=1 if lowers else 0,
        changed_groups=(service.owner_group_id,),
    )


async def request_if_lowered(
    session: AsyncSession,
    actor: CurrentUser,
    gate: attr_changes.ServiceGate,
    service: Service,
    project: Project,
    action: str,
    *,
    justification: str | None,
) -> WriteResult | None:
    """Open the request when the organization asks for approval and the
    link or unlink lowers the project's effective tier (it commits), or None
    to apply directly."""
    if not gate.gated:
        return None
    before, after = contexts_after(action, service, await project_contexts(session, project.id))
    judgment = judge(service, project, before, after)
    if not judgment.is_loosening:
        return None
    refuse_unless_requests_enabled()
    request = await crs.create_request(
        session,
        actor,
        organization_id=service.organization_id,
        group_id=service.owner_group_id,
        target_kind=SERVICE_LINK,
        target_id=service.id,
        target_key=str(project.id),
        payload={
            "service_id": str(service.id),
            "project_id": str(project.id),
            "action": action,
            "previous": labels(before),
            "next": labels(after),
            **judgment.payload(),
        },
        classification=judgment.classification,
        base_revision=gate.revision,
        justification=justification,
    )
    log.info(
        "service.link_change.requested",
        change_request_id=str(request.id),
        service_id=str(service.id),
        project_id=str(project.id),
        action=action,
    )
    return WriteResult(
        outcome=REQUESTED, judgment=judgment, policy_revision=gate.revision, change_request=request
    )


# ---------------------------------------------------------------------------
# Applier
# ---------------------------------------------------------------------------


def _unappliable(message: str) -> crs.ChangeRequestApplyUnavailable:
    return crs.ChangeRequestApplyUnavailable(message)


def _requested(request: ChangeRequest) -> tuple[str, uuid.UUID, list[str]]:
    """The action, the project and the recorded contexts, or 409."""
    payload = request.payload if isinstance(request.payload, dict) else {}
    if payload.get("service_id") != str(request.target_id):
        raise _unappliable("the request does not name the service it changes")
    action = payload.get("action")
    if action not in ACTIONS:
        raise _unappliable("the request does not say whether to link or unlink")
    raw_project = payload.get("project_id")
    if not isinstance(raw_project, str) or raw_project != request.target_key:
        raise _unappliable("the request does not name the project it changes")
    try:
        project_id = uuid.UUID(raw_project)
    except ValueError:
        raise _unappliable("the request does not name the project it changes") from None
    previous = payload.get("previous")
    if not isinstance(previous, list) or not all(isinstance(item, str) for item in previous):
        raise _unappliable("the request does not say what the project had")
    return str(action), project_id, list(previous)


async def _locked_project(session: AsyncSession, project_id: uuid.UUID) -> Project | None:
    project: Project | None = (
        await session.execute(
            select(Project)
            .where(Project.id == project_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    return project


async def _in_owner_tree(session: AsyncSession, service: Service, project: Project) -> bool:
    row = await session.execute(
        select(Group.id).where(
            Group.id == project.group_id,
            Group.organization_id == service.organization_id,
            subtree_scope_filter([service.owner_group_id]),
        )
    )
    return row.first() is not None


async def _existing_link(
    session: AsyncSession, service: Service, project: Project
) -> ServiceProject | None:
    link: ServiceProject | None = (
        await session.execute(
            select(ServiceProject).where(
                ServiceProject.service_id == service.id,
                ServiceProject.project_id == project.id,
            )
        )
    ).scalar_one_or_none()
    return link


async def apply_service_link_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Link or unlink the project a ``service_link`` request names."""
    if not services_enabled():
        raise _unappliable(
            "services are switched off (SERVICES_ENABLED); the request stays pending"
        )
    await recheck_revision(session, request)
    action, project_id, previous = _requested(request)
    service = await attr_changes._locked_service(session, request)
    if service is None:
        raise _unappliable("the service is gone")
    if service.organization_id != request.organization_id:
        raise _unappliable("the service moved to another organization; ask again there")
    project = await _locked_project(session, project_id)
    if project is None:
        raise _unappliable("the project is gone")
    linked = await project_contexts(session, project.id)
    if labels(context for _service_id, context in linked) != previous:
        raise _unappliable(
            "the services the project is linked to changed after the request; ask again"
        )
    link = await _existing_link(session, service, project)
    bind_audit_team(service.owner_group_id)
    if action == LINK:
        if not await _in_owner_tree(session, service, project):
            raise _unappliable("the project is no longer in the owner group's tree")
        if project.archived_at is not None:
            raise _unappliable("the project is archived; restore it and ask again")
        if link is not None:
            raise _unappliable("the project is already linked to this service")
        session.add(ServiceProject(service_id=service.id, project_id=project.id))
    else:
        if link is None:
            raise _unappliable("the project is no longer linked to this service")
        # An ORM delete, so the audit listener records it.
        await session.delete(link)
    try:
        await session.flush()
    except IntegrityError:
        raise _unappliable("the link no longer fits the service; ask again") from None
    from services.deployment_records import request_recompute_after_link_change

    await request_recompute_after_link_change(session, [project.id])
    log.info(
        "service.link_change.applied",
        change_request_id=str(request.id),
        service_id=str(service.id),
        project_id=str(project.id),
        action=action,
    )


crs.register_target_handler(
    SERVICE_LINK,
    crs.TargetHandler(
        apply=apply_service_link_request,
        current_group=attr_changes.service_group,
        authority=attr_changes.service_authority,
    ),
)


__all__ = [
    "ACTIONS",
    "CONTEXTS_FIELD",
    "LINK",
    "SERVICE_LINK",
    "UNLINK",
    "ReparentLowering",
    "apply_service_link_request",
    "contexts_after",
    "judge",
    "label",
    "labels",
    "owner_move_lowering",
    "project_contexts",
    "reparent_lowering",
    "request_if_lowered",
]
