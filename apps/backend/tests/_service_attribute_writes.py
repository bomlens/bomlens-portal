# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shared setup for service attribute writes behind change requests (D3-9).

The world is :class:`tests._check_policies.PolicyWorld` plus a root
administrator who is a viewer of ``child`` and one service owned by
``child``, internet-facing and in production, with ``p_grand`` linked.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from httpx import AsyncClient, Response
from sqlalchemy import select

from models import User
from models.service import Service
from tests._check_policies import PolicyWorld, revision, seed_policy_world, set_mode
from tests._existing_policy_writes import bearer, factory_of
from tests._helpers import make_membership, make_user


@dataclass
class ServiceWorld:
    w: PolicyWorld
    root_admin_child_viewer: User
    service_id: uuid.UUID


async def seed_service_world(
    client: AsyncClient,
    mode: str = "loosening_only",
    *,
    exposure: str = "internet",
    environment: str = "production",
) -> ServiceWorld:
    """Seed the world through the API, so the service is made as a person makes it."""
    factory = factory_of(client)
    async with factory() as session:
        world = await seed_policy_world(session)
        mixed = await make_user(session)
        await make_membership(session, user=mixed, team=world.root, role="group_admin")
        await make_membership(session, user=mixed, team=world.child, role="viewer")
    created = await client.post(
        "/v1/services",
        json={
            "owner_group_id": str(world.child.id),
            "name": "payments",
            "exposure": exposure,
            "environment": environment,
        },
        headers=bearer(world.child_admin),
    )
    assert created.status_code == 201, created.text
    service_id = uuid.UUID(created.json()["id"])
    linked = await client.post(
        f"/v1/services/{service_id}/projects",
        json={"project_id": str(world.p_grand.id)},
        headers=bearer(world.child_admin),
    )
    assert linked.status_code == 201, linked.text
    async with factory() as session:
        await set_mode(session, world.org.id, mode)
    return ServiceWorld(w=world, root_admin_child_viewer=mixed, service_id=service_id)


async def set_approval(client: AsyncClient, world: ServiceWorld, mode: str) -> None:
    async with factory_of(client)() as session:
        await set_mode(session, world.w.org.id, mode)


async def org_revision(client: AsyncClient, world: ServiceWorld) -> int:
    async with factory_of(client)() as session:
        return await revision(session, world.w.org.id)


async def patch(client: AsyncClient, user: User, service_id: uuid.UUID, **body: Any) -> Response:
    return await client.patch(f"/v1/services/{service_id}", json=body, headers=bearer(user))


async def stored(client: AsyncClient, service_id: uuid.UUID) -> Service:
    """The service row as the database has it, behind the API."""
    async with factory_of(client)() as session:
        row: Service = (
            await session.execute(select(Service).where(Service.id == service_id))
        ).scalar_one()
        return row


async def decide(
    client: AsyncClient, user: User, request_id: Any, approve: bool = True
) -> Response:
    return await client.post(
        f"/v1/change-requests/{request_id}/decision",
        json={"approve": approve},
        headers=bearer(user),
    )


async def withdraw(client: AsyncClient, user: User, request_id: Any) -> Response:
    return await client.post(f"/v1/change-requests/{request_id}/cancel", headers=bearer(user))


__all__ = [
    "ServiceWorld",
    "decide",
    "org_revision",
    "patch",
    "seed_service_world",
    "set_approval",
    "stored",
    "withdraw",
]
