# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shared setup for the check policy write tests (unit 4-05a)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models import Organization, Project, SecurityCheckPolicy, Team, User
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    principal_loaded_from_db,
)


@dataclass
class PolicyWorld:
    """One organization with a three-deep chain and an empty group::

        root ── child ── grand (project p_grand)
          │       └──── empty (no project)
          └──── sibling (project p_sibling)
        root (project p_root)

    and a second organization, so every way of not reaching a group exists.
    """

    org: Organization
    root: Team
    child: Team
    grand: Team
    empty: Team
    sibling: Team
    other_org: Organization
    other_group: Team
    p_root: Project
    p_grand: Project
    p_sibling: Project
    root_admin: User
    child_admin: User
    child_admin2: User
    developer: User
    viewer: User
    sibling_admin: User
    outsider: User
    super_admin: User
    super_admin2: User


async def seed_policy_world(session: AsyncSession) -> PolicyWorld:
    org = await make_organization(session)
    root = await make_team(session, organization=org)
    child = await make_team(session, organization=org, parent=root)
    grand = await make_team(session, organization=org, parent=child)
    empty = await make_team(session, organization=org, parent=child)
    sibling = await make_team(session, organization=org, parent=root)
    other_org = await make_organization(session)
    other_group = await make_team(session, organization=other_org)
    people: dict[str, User] = {}
    for name in (
        "root_admin",
        "child_admin",
        "child_admin2",
        "developer",
        "viewer",
        "sibling_admin",
        "outsider",
    ):
        people[name] = await make_user(session)
    await make_membership(session, user=people["root_admin"], team=root, role="group_admin")
    await make_membership(session, user=people["child_admin"], team=child, role="group_admin")
    await make_membership(session, user=people["child_admin2"], team=child, role="group_admin")
    await make_membership(session, user=people["developer"], team=child, role="developer")
    await make_membership(session, user=people["viewer"], team=child, role="viewer")
    await make_membership(session, user=people["sibling_admin"], team=sibling, role="group_admin")
    await make_membership(session, user=people["outsider"], team=other_group, role="group_admin")
    return PolicyWorld(
        org=org,
        root=root,
        child=child,
        grand=grand,
        empty=empty,
        sibling=sibling,
        other_org=other_org,
        other_group=other_group,
        p_root=await make_project(session, team=root),
        p_grand=await make_project(session, team=grand),
        p_sibling=await make_project(session, team=sibling),
        super_admin=await make_user(session, is_superuser=True),
        super_admin2=await make_user(session, is_superuser=True),
        **people,
    )


async def principal(session: AsyncSession, user: User) -> CurrentUser:
    return await principal_loaded_from_db(session, user=user)


async def set_mode(session: AsyncSession, organization_id: uuid.UUID, mode: str) -> None:
    """Set ``policy_change_approval`` behind the API (test setup only)."""
    await session.execute(
        update(Organization)
        .where(Organization.id == organization_id)
        .values(policy_change_approval=mode)
    )
    await session.commit()


async def assert_default_mode(session: AsyncSession, organization_id: uuid.UUID) -> None:
    """The organization asks for approval of a loosening although no test code
    set it: what follows runs under the product's default."""
    stored = (
        await session.execute(
            select(Organization.policy_change_approval).where(Organization.id == organization_id)
        )
    ).scalar_one()
    assert stored == "loosening_only"


async def put_row(
    session: AsyncSession,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    check_type: str,
    **values: Any,
) -> None:
    """Insert a row behind the API (test setup only)."""
    session.add(
        SecurityCheckPolicy(
            organization_id=organization_id,
            group_id=group_id,
            check_type=check_type,
            **values,
        )
    )
    await session.commit()


async def stored_row(
    session: AsyncSession,
    organization_id: uuid.UUID,
    group_id: uuid.UUID | None,
    check_type: str,
) -> dict[str, Any] | None:
    """The row's policy columns as committed, or None."""
    clause = (
        SecurityCheckPolicy.group_id == group_id
        if group_id is not None
        else SecurityCheckPolicy.group_id.is_(None)
    )
    row = (
        await session.execute(
            select(
                SecurityCheckPolicy.block_severity,
                SecurityCheckPolicy.enforcement_mode,
                SecurityCheckPolicy.missing_run_mode,
            ).where(
                SecurityCheckPolicy.organization_id == organization_id,
                SecurityCheckPolicy.check_type == check_type,
                clause,
            )
        )
    ).one_or_none()
    return dict(row._mapping) if row is not None else None


async def revision(session: AsyncSession, organization_id: uuid.UUID) -> int:
    value: int = (
        await session.execute(
            select(Organization.policy_revision).where(Organization.id == organization_id)
        )
    ).scalar_one()
    return value


__all__ = [
    "PolicyWorld",
    "principal",
    "put_row",
    "revision",
    "seed_policy_world",
    "set_mode",
    "stored_row",
]
