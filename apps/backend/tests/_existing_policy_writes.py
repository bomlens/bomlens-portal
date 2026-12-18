# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shared setup for the existing policy write paths behind change requests
(unit 4-05b): ``gate_policies`` PUT and DELETE, the not-applicable
declaration, and baseline key designation, replacement and revocation."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import create_access_token
from models import (
    GatePolicy,
    ProjectSecurityCheckBaselineKey,
    ProjectSecurityCheckSetting,
    User,
)
from tests._check_policies import PolicyWorld, put_row, revision, seed_policy_world, set_mode
from tests._helpers import make_membership, make_user

#: A gate the world's organization floors to ``block`` (the org row), and one
#: left at the built-in ``observe``.
BLOCKED = "sast"
OBSERVED = "iac"


@dataclass
class WritesWorld:
    """:class:`tests._check_policies.PolicyWorld` plus what these paths need:
    the organization's ``sast`` gate at ``block``, two API keys that may be
    baseline keys of ``p_grand``, and a root administrator who is a viewer of
    ``child``."""

    w: PolicyWorld
    key1: uuid.UUID
    key2: uuid.UUID
    root_admin_child_viewer: User


def factory_of(client: AsyncClient) -> Any:
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


def bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def seed_writes_world(client: AsyncClient, mode: str = "loosening_only") -> WritesWorld:
    from tests._security_check_upload import issue_key

    factory = factory_of(client)
    async with factory() as session:
        world = await seed_policy_world(session)
        await set_mode(session, world.org.id, mode)
        await put_row(session, world.org.id, None, BLOCKED, enforcement_mode="block")
        mixed = await make_user(session)
        await make_membership(session, user=mixed, team=world.root, role="group_admin")
        await make_membership(session, user=mixed, team=world.child, role="viewer")
    key1, _ = await issue_key(factory, issuer=world.child_admin, project_id=world.p_grand.id)
    key2, _ = await issue_key(factory, issuer=world.child_admin, project_id=world.p_grand.id)
    return WritesWorld(w=world, key1=key1, key2=key2, root_admin_child_viewer=mixed)


async def set_approval(client: AsyncClient, world: WritesWorld, mode: str) -> None:
    async with factory_of(client)() as session:
        await set_mode(session, world.w.org.id, mode)


async def org_revision(client: AsyncClient, world: WritesWorld) -> int:
    async with factory_of(client)() as session:
        return await revision(session, world.w.org.id)


# ---------------------------------------------------------------------------
# The paths
# ---------------------------------------------------------------------------


async def gate_put(client: AsyncClient, user: User, group: Any, **body: Any) -> Response:
    return await client.put(f"/v1/gate-policies/teams/{group.id}", json=body, headers=bearer(user))


async def gate_org_put(client: AsyncClient, user: User, org: Any, **body: Any) -> Response:
    return await client.put(f"/v1/gate-policies/org/{org.id}", json=body, headers=bearer(user))


async def gate_delete(client: AsyncClient, user: User, group: Any) -> Response:
    return await client.delete(f"/v1/gate-policies/teams/{group.id}", headers=bearer(user))


def _checks(project: Any) -> str:
    return f"/v1/projects/{project.id}/security-checks"


async def declare(
    client: AsyncClient,
    user: User,
    project: Any,
    check_type: str,
    not_applicable: bool,
    reason: str | None = "no code of this kind",
) -> Response:
    return await client.put(
        f"{_checks(project)}/{check_type}/settings",
        json={"not_applicable": not_applicable, "reason": reason},
        headers=bearer(user),
    )


async def designate(
    client: AsyncClient,
    user: User,
    project: Any,
    check_type: str,
    key_id: uuid.UUID,
    replaces: uuid.UUID | None = None,
) -> Response:
    body: dict[str, Any] = {
        "api_key_id": str(key_id),
        "declared_default_branch": True,
        "declared_full_scope": True,
        "declared_unfiltered": True,
        "declaration_note": "push job on main",
    }
    if replaces is not None:
        body["replaces"] = str(replaces)
    return await client.post(
        f"{_checks(project)}/{check_type}/baseline-keys", json=body, headers=bearer(user)
    )


async def revoke(
    client: AsyncClient,
    user: User,
    project: Any,
    check_type: str,
    designation_id: uuid.UUID,
    reason: str = "rotated out",
) -> Response:
    return await client.post(
        f"{_checks(project)}/{check_type}/baseline-keys/{designation_id}/revoke",
        json={"reason": reason},
        headers=bearer(user),
    )


async def decide(
    client: AsyncClient, user: User, request_id: Any, approve: bool = True
) -> Response:
    return await client.post(
        f"/v1/change-requests/{request_id}/decision",
        json={"approve": approve},
        headers=bearer(user),
    )


# ---------------------------------------------------------------------------
# State, read behind the API
# ---------------------------------------------------------------------------


async def gate_row(client: AsyncClient, org_id: uuid.UUID, group_id: uuid.UUID | None) -> Any:
    clause = GatePolicy.team_id == group_id if group_id else GatePolicy.team_id.is_(None)
    async with factory_of(client)() as session:
        row = (
            await session.execute(
                select(
                    GatePolicy.epss_threshold,
                    GatePolicy.reachable_critical_only,
                    GatePolicy.malicious_blocks,
                    GatePolicy.approval_required_statuses,
                ).where(GatePolicy.organization_id == org_id, clause)
            )
        ).one_or_none()
        return tuple(row) if row is not None else None


async def put_gate_row(
    client: AsyncClient, org_id: uuid.UUID, group_id: uuid.UUID | None, **values: Any
) -> None:
    async with factory_of(client)() as session:
        session.add(GatePolicy(organization_id=org_id, team_id=group_id, **values))
        await session.commit()


async def declaration(client: AsyncClient, project_id: uuid.UUID, check_type: str) -> Any:
    async with factory_of(client)() as session:
        row = (
            await session.execute(
                select(
                    ProjectSecurityCheckSetting.not_applicable,
                    ProjectSecurityCheckSetting.reason,
                    ProjectSecurityCheckSetting.updated_by_user_id,
                ).where(
                    ProjectSecurityCheckSetting.project_id == project_id,
                    ProjectSecurityCheckSetting.check_type == check_type,
                )
            )
        ).one_or_none()
        return tuple(row) if row is not None else None


async def put_declaration(
    client: AsyncClient, project_id: uuid.UUID, check_type: str, by: User
) -> None:
    async with factory_of(client)() as session:
        session.add(
            ProjectSecurityCheckSetting(
                project_id=project_id,
                check_type=check_type,
                not_applicable=True,
                reason="declared before",
                updated_by_user_id=by.id,
            )
        )
        await session.commit()


async def designations(client: AsyncClient, project_id: uuid.UUID, check_type: str) -> Any:
    """Every designation of the gate as (api_key_id, active, designated_by,
    revoked_by, revoke_reason), oldest first."""
    async with factory_of(client)() as session:
        rows = await session.execute(
            select(
                ProjectSecurityCheckBaselineKey.api_key_id,
                ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
                ProjectSecurityCheckBaselineKey.designated_by_user_id,
                ProjectSecurityCheckBaselineKey.revoked_by_user_id,
                ProjectSecurityCheckBaselineKey.revoke_reason,
            )
            .where(
                ProjectSecurityCheckBaselineKey.project_id == project_id,
                ProjectSecurityCheckBaselineKey.check_type == check_type,
            )
            .order_by(ProjectSecurityCheckBaselineKey.designated_at)
        )
        return [tuple(row) for row in rows]


async def seed_designation(
    client: AsyncClient, project_id: uuid.UUID, check_type: str, key_id: uuid.UUID
) -> uuid.UUID:
    from tests._security_check_upload import designate as seed

    return await seed(
        factory_of(client), project_id=project_id, api_key_id=key_id, check_type=check_type
    )


async def in_session(client: AsyncClient, work: Callable[[AsyncSession], Awaitable[Any]]) -> Any:
    async with factory_of(client)() as session:
        return await work(session)


__all__ = [
    "BLOCKED",
    "OBSERVED",
    "WritesWorld",
    "bearer",
    "decide",
    "declaration",
    "declare",
    "designate",
    "designations",
    "factory_of",
    "gate_delete",
    "gate_org_put",
    "gate_put",
    "gate_row",
    "in_session",
    "org_revision",
    "put_declaration",
    "put_gate_row",
    "revoke",
    "seed_designation",
    "seed_writes_world",
    "set_approval",
]
