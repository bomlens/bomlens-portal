# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A caller's role in a group, and whether it administers the group.

Moved here from :mod:`services.vulnerability_service` (unit 4-01 review) so
that modules with nothing to do with findings, the approval core first, can
ask the question without importing the findings service.
:mod:`services.vulnerability_service` keeps its old private names as aliases.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import is_super_admin
from core.security import CurrentUser, _has_at_least

#: Roles that administer a group.
GROUP_ADMIN_ROLES = frozenset({"group_admin", "super_admin"})
#: Lowest role that may change a project of the group.
PROJECT_WRITE_MIN_ROLE = "developer"


def role_in_group(
    actor: CurrentUser, group_id: uuid.UUID, *, role: str | None = None
) -> str | None:
    """Return the actor's role inside ``group_id``, or None if not a member.

    ``role`` is the role a write resolved with
    :func:`services.security_check_access.effective_project_role` (the
    nearest membership on the group path, cascade-aware, the stage 2a rule):
    when given it is the answer. Without it the principal's own map answers,
    as for the callers that have not moved yet.

    super_admin returns "super_admin" without an explicit membership row so
    role-gated checks can short-circuit.

    This is a role lookup, not a reach decision, so it uses the identity
    helper: every caller has already passed ``assert_team_access`` (or
    ``get_project``) for this same group, which is where a super admin's
    reach, the public-demo boundary included, is decided. Synchronous so the
    pure guards that use it are testable without a session.
    """
    if role is not None:
        return role
    if is_super_admin(actor):
        return "super_admin"
    return actor.team_roles.get(group_id)


def is_group_admin(actor: CurrentUser, group_id: uuid.UUID, *, role: str | None = None) -> bool:
    """Whether the actor administers ``group_id`` (see :func:`role_in_group`)."""
    return role_in_group(actor, group_id, role=role) in GROUP_ADMIN_ROLES


async def assert_may_write_project(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID,
    *,
    refuse: Callable[[str], Exception],
) -> None:
    """Raise ``refuse(detail)`` unless the caller holds at least
    :data:`PROJECT_WRITE_MIN_ROLE` in ``group_id``, the project's own group.

    The role is the nearest membership on the group path
    (:func:`services.security_check_access.effective_project_role`). Call it
    after the reach check, which owns the answer an outsider gets, and before
    reading any state.
    """
    from services.security_check_access import effective_project_role

    role = await effective_project_role(session, actor, group_id)
    if role is None or not _has_at_least(role, PROJECT_WRITE_MIN_ROLE):
        raise refuse(f"this requires role >= {PROJECT_WRITE_MIN_ROLE} in the project's group")


async def assert_administers_project(
    session: AsyncSession,
    actor: CurrentUser,
    group_id: uuid.UUID,
    *,
    refuse: Callable[[str], Exception],
) -> None:
    """Raise ``refuse(detail)`` unless the caller administers ``group_id``, the
    project's own group.

    ``require_role("group_admin")`` on a route asks for the highest role the
    caller holds anywhere, so it is not this check. The role is read from the
    database as in :func:`assert_may_write_project`, and the call goes in the
    same place: after the reach check, before reading any state.
    """
    from services.security_check_access import effective_project_role

    if await effective_project_role(session, actor, group_id) not in GROUP_ADMIN_ROLES:
        raise refuse("this requires role >= group_admin in the project's group")


__all__ = [
    "GROUP_ADMIN_ROLES",
    "PROJECT_WRITE_MIN_ROLE",
    "assert_administers_project",
    "assert_may_write_project",
    "is_group_admin",
    "role_in_group",
]
