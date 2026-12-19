# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shared setup for the change request tests (unit 4-03)."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models import Organization, Team, User
from models.change_request import ChangeRequest
from services import change_request_service as crs
from tests._helpers import (
    make_membership,
    make_organization,
    make_team,
    make_user,
    principal_loaded_from_db,
)


@dataclass
class World:
    """One organization with a group and its people, a sibling group, and a
    second organization, so every way of not reaching a request exists."""

    org: Organization
    group: Team
    sibling: Team
    other_org: Organization
    other_org_group: Team
    requester: User
    approver: User
    developer: User
    viewer: User
    sibling_admin: User
    other_org_admin: User
    super_admin: User
    second_super_admin: User


async def seed_world(session: AsyncSession) -> World:
    org = await make_organization(session)
    group = await make_team(session, organization=org)
    sibling = await make_team(session, organization=org)
    other_org = await make_organization(session)
    other_org_group = await make_team(session, organization=other_org)
    people: dict[str, User] = {}
    for name in (
        "requester",
        "approver",
        "developer",
        "viewer",
        "sibling_admin",
        "other_org_admin",
    ):
        people[name] = await make_user(session)
    await make_membership(session, user=people["requester"], team=group, role="group_admin")
    await make_membership(session, user=people["approver"], team=group, role="group_admin")
    await make_membership(session, user=people["developer"], team=group, role="developer")
    await make_membership(session, user=people["viewer"], team=group, role="viewer")
    await make_membership(session, user=people["sibling_admin"], team=sibling, role="group_admin")
    await make_membership(
        session, user=people["other_org_admin"], team=other_org_group, role="group_admin"
    )
    super_admin = await make_user(session, is_superuser=True)
    second_super_admin = await make_user(session, is_superuser=True)
    return World(
        org=org,
        group=group,
        sibling=sibling,
        other_org=other_org,
        other_org_group=other_org_group,
        super_admin=super_admin,
        second_super_admin=second_super_admin,
        **people,
    )


async def principal(session: AsyncSession, user: User) -> CurrentUser:
    return await principal_loaded_from_db(session, user=user)


async def open_request(
    session: AsyncSession,
    world: World,
    *,
    requester: User | None = None,
    target_kind: str = "service_attribute",
    group: Team | None = None,
    organization_wide: bool = False,
    target_id: uuid.UUID | None = None,
    payload: dict[str, Any] | None = None,
    base_revision: int | None = None,
) -> ChangeRequest:
    """A pending loosening request on the group's gate policy (by default),
    computed against the organization's revision now unless ``base_revision``
    says which one the writer read."""
    group = group or world.group
    actor = await principal(session, requester or world.requester)
    if base_revision is None:
        base_revision = await current_revision(session, world.org.id)
    return await crs.create_request(
        session,
        actor,
        organization_id=world.org.id,
        group_id=None if organization_wide else group.id,
        target_kind=target_kind,
        target_id=target_id or (world.org.id if organization_wide else group.id),
        payload=payload or {"epss_threshold": 0.9},
        classification="loosening",
        base_revision=base_revision,
        justification="release freeze",
    )


async def current_revision(session: AsyncSession, organization_id: uuid.UUID) -> int:
    """What a writer reads before it computes a change."""
    revision: int = (
        await session.execute(
            select(Organization.policy_revision).where(Organization.id == organization_id)
        )
    ).scalar_one()
    return revision


async def make_due(session: AsyncSession, request_id: uuid.UUID) -> None:
    """Move a request's window into the past (created 15 days ago, due yesterday)."""
    await session.execute(
        text(
            "UPDATE change_requests SET created_at = now() - interval '15 days', "
            "expires_at = now() - interval '1 day' WHERE id = :id"
        ),
        {"id": request_id},
    )
    await session.commit()


async def bump_revision(session: AsyncSession, organization_id: uuid.UUID) -> None:
    """Another policy change landed: the organization's revision moved."""
    await session.execute(
        text("UPDATE organizations SET policy_revision = policy_revision + 1 WHERE id = :id"),
        {"id": organization_id},
    )
    await session.commit()


@dataclass
class RecordingApplier:
    """A test applier: writes the payload into the organization's settings
    (so an applied change is visible in the database) and records the call."""

    calls: list[uuid.UUID] = field(default_factory=list)

    async def __call__(self, session: AsyncSession, actor: CurrentUser, row: ChangeRequest) -> None:
        organization = await session.get(Organization, row.organization_id)
        assert organization is not None
        organization.settings = {**organization.settings, f"probe_{row.id}": row.payload}
        self.calls.append(row.id)


@contextmanager
def registered(*kinds: str, applier: Any = None) -> Iterator[RecordingApplier]:
    """Register a recording applier for ``kinds`` for the duration of the block."""
    recording = applier or RecordingApplier()
    # The real appliers (unit 4-05a) are registered at import; the recording
    # one stands in for them here and they come back afterwards.
    crs.load_appliers()
    previous = {kind: crs.target_handler(kind) for kind in kinds}
    for kind in kinds:
        crs.unregister_target_handler(kind)
        crs.register_target_handler(kind, crs.TargetHandler(apply=recording))
    try:
        yield recording
    finally:
        for kind in kinds:
            crs.unregister_target_handler(kind)
            handler = previous[kind]
            if handler is not None:
                crs.register_target_handler(kind, handler)


@contextmanager
def unregistered(kind: str) -> Iterator[None]:
    """No handler for ``kind`` for the duration of the block: every target
    kind has a real applier since D3-9, so the fail-closed path of a kind
    without one is shown by taking a real one away."""
    crs.load_appliers()
    previous = crs.target_handler(kind)
    crs.unregister_target_handler(kind)
    try:
        yield
    finally:
        crs.unregister_target_handler(kind)
        if previous is not None:
            crs.register_target_handler(kind, previous)


__all__ = [
    "RecordingApplier",
    "World",
    "bump_revision",
    "current_revision",
    "make_due",
    "open_request",
    "principal",
    "registered",
    "seed_world",
    "unregistered",
]
