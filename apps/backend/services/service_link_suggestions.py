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
  service, compared without case. An older report that a newer one
  contradicts suggests nothing.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models import Project, SecurityCheckRun
from models.service import ServiceProject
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
    stmt = (
        select(
            Project.id,
            Project.name,
            Project.slug,
            Project.group_id,
            latest.c.reported_service,
            latest.c.reported_environment,
            latest.c.received_at,
        )
        .join(latest, latest.c.project_id == Project.id)
        .where(
            scope,
            func.lower(latest.c.reported_service) == func.lower(service.name),
            ~linked,
        )
    )
    total = int(
        (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    )
    rows = await session.execute(
        stmt.order_by(latest.c.received_at.desc(), Project.id).limit(limit).offset(offset)
    )
    return (
        [
            LinkSuggestion(
                project_id=r[0],
                project_name=r[1],
                project_slug=r[2],
                group_id=r[3],
                reported_service=r[4],
                reported_environment=r[5],
                reported_at=r[6],
            )
            for r in rows
        ],
        total,
    )


__all__ = ["LinkSuggestion", "link_suggestions"]
