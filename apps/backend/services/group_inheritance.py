# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which groups a group inherits from and passes down to, under GROUP_CASCADE.

One answer for every reader that walks the group tree outside the
permission helpers: the alerts that pick a group's admins, and the finding
exceptions whose group rules reach projects (unit 2a-11). With
``GROUP_CASCADE_ENABLED`` on, a group inherits from its ancestors
(``groups.path``) and passes down to every group below it; with it off, a
group stands alone, as :func:`services.security_check_access.effective_project_role`
reads roles.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from core.config import group_cascade_enabled
from models.auth import Group


def inherited_path(stored: Sequence[uuid.UUID] | None) -> list[uuid.UUID]:
    """The ancestors whose memberships and rules reach a group, root first:
    its stored ``path`` with the cascade on, none with it off."""
    if not group_cascade_enabled():
        return []
    return list(stored or [])


def ancestors_sync(session: Session, group_id: uuid.UUID) -> list[uuid.UUID]:
    if not group_cascade_enabled():
        return []
    found = session.execute(select(Group.path).where(Group.id == group_id)).scalar_one_or_none()
    return inherited_path(found)


async def ancestors(session: AsyncSession, group_id: uuid.UUID) -> list[uuid.UUID]:
    if not group_cascade_enabled():
        return []
    found = (
        await session.execute(select(Group.path).where(Group.id == group_id))
    ).scalar_one_or_none()
    return inherited_path(found)


def reached_by(group_id: uuid.UUID, group: Any = Group) -> ColumnElement[bool]:
    """Groups (rows of ``group``) that a group's rules reach: itself, and with
    the cascade on every group below it."""
    if not group_cascade_enabled():
        return group.id == group_id  # type: ignore[no-any-return]
    return or_(group.id == group_id, group.path.contains([group_id]))


__all__ = ["ancestors", "ancestors_sync", "inherited_path", "reached_by"]
