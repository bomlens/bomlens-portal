# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Service link suggestions from what CI reported (DevSecOps stage 3, unit 3-09).

An upload may say which service and environment it deployed to (the
optional ``service`` and ``environment`` fields, stored on the run row as
``reported_service`` and ``reported_environment``). Whoever holds an upload
key chooses those values, so they are reported values (design principle 5)
and decide nothing (D3-8): this module is their only reader outside the
upload, and all it does is list projects a Team Admin may want to link.
Linking stays the person's call, through
:func:`services.service_catalog.link_project`. No priority, exposure,
environment or link is read from or written by a report;
``tests/unit/test_reported_service_readers.py`` keeps it so.

A project is suggested for a service when all of these hold:

- the caller may see the service and is Team Admin of its owner group (or a
  super admin), in that order: 404, then 403, as for a link;
- the project is one the caller sees among the service's possible links
  (:func:`services.service_catalog.linked_project_scope`: readable, in the
  owner group's organization and tree now, not archived), so a suggestion
  never names a project the caller could not link;
- the project is not linked to the service yet;
- the newest upload of the project that reported a service names this
  service, both compared in :func:`services.security_check_fields.service_match_key`
  (NFKC and Unicode case folding on both sides). An older report that a
  newer one contradicts suggests nothing;
- no other service of the organization has the same match key while its
  owner group's tree also holds the project. Two such services make the
  report ambiguous, so it is suggested to neither. This looks at services
  the caller may not see; an empty list is all it tells them.

Each suggestion names its source, the run and the key prefix or user that
uploaded it, so the Team Admin can judge it. Neither is verified: the run
says what the holder of that key sent. A replay of the same ``run_key``
keeps the first upload's values, so the run named is the first one.

The match key is computed in Python, so the newest report of every candidate
project (the service's tree, at most one row each) is read and paged here.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models import APIKey, Project, SecurityCheckRun
from models.auth import Group
from models.service import Service, ServiceProject
from services.group_service import subtree_scope_filter
from services.security_check_fields import service_match_key
from services.service_catalog import _assert_admin, _visible_service, linked_project_scope


@dataclass(frozen=True)
class LinkSuggestion:
    project_id: uuid.UUID
    project_name: str
    project_slug: str
    group_id: uuid.UUID
    reported_service: str
    reported_environment: str | None
    reported_at: datetime
    run_id: uuid.UUID
    #: Of the key that uploaded the run; None for a signed-in upload or a key
    #: deleted since.
    api_key_prefix: str | None
    uploaded_by_user_id: uuid.UUID | None


async def link_suggestions(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    *,
    limit: int,
    offset: int,
) -> tuple[list[LinkSuggestion], int]:
    """Projects whose CI last reported this service and that are not linked
    to it, newest report first. Reads only; nothing is written."""
    service = await _visible_service(session, actor, service_id)
    await _assert_admin(session, actor, service.owner_group_id)

    scope = linked_project_scope(
        actor, owner_group_id=service.owner_group_id, organization_id=service.organization_id
    )
    run = SecurityCheckRun
    latest = (
        select(
            run.project_id,
            run.reported_service,
            run.reported_environment,
            run.received_at,
            run.id.label("run_id"),
            run.api_key_id,
            run.uploaded_by_user_id,
        )
        .where(
            run.project_id.in_(select(Project.id).where(scope)),
            run.reported_service.is_not(None),
        )
        .distinct(run.project_id)
        .order_by(run.project_id, run.received_at.desc(), run.id.desc())
        .subquery("latest_report")
    )
    linked = exists(
        select(ServiceProject.id).where(
            ServiceProject.service_id == service.id,
            ServiceProject.project_id == Project.id,
        )
    )
    key = service_match_key(service.name)
    ambiguous = await _ambiguous_groups(session, service, key)
    stmt = (
        select(
            Project.id,
            Project.name,
            Project.slug,
            Project.group_id,
            latest.c.reported_service,
            latest.c.reported_environment,
            latest.c.received_at,
            latest.c.run_id,
            APIKey.key_prefix,
            latest.c.uploaded_by_user_id,
        )
        .join(latest, latest.c.project_id == Project.id)
        .outerjoin(APIKey, APIKey.id == latest.c.api_key_id)
        .where(scope, ~linked)
        .order_by(latest.c.received_at.desc(), Project.id)
    )
    matches = [
        LinkSuggestion(
            project_id=r[0],
            project_name=r[1],
            project_slug=r[2],
            group_id=r[3],
            reported_service=r[4],
            reported_environment=r[5],
            reported_at=r[6],
            run_id=r[7],
            api_key_prefix=r[8],
            uploaded_by_user_id=r[9],
        )
        for r in await session.execute(stmt)
        if service_match_key(r[4]) == key and r[3] not in ambiguous
    ]
    return matches[offset : offset + limit], len(matches)


async def _ambiguous_groups(session: AsyncSession, service: Service, key: str) -> set[uuid.UUID]:
    """Groups whose projects another service of the organization could claim
    under the same match key: the trees of those services' owner groups."""
    others = await session.execute(
        select(Service.owner_group_id, Service.name).where(
            Service.organization_id == service.organization_id, Service.id != service.id
        )
    )
    owners = [owner for owner, name in others if service_match_key(name) == key]
    if not owners:
        return set()
    rows = await session.execute(
        select(Group.id).where(
            subtree_scope_filter(owners), Group.organization_id == service.organization_id
        )
    )
    return set(rows.scalars())


__all__ = ["LinkSuggestion", "link_suggestions"]
