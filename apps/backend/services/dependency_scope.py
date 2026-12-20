# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
CycloneDX ``scope: excluded`` (``DEPENDENCY_SCOPE_EXCLUDED_ENABLED``).

A component version is excluded *in a scan* when every one of its rows in that
scan says ``excluded``. One path that says anything else, including nothing
(CycloneDX reads an absent scope as ``required``), keeps it judged.

While the setting is off every helper here adds no condition at all, so the
queries are the ones they were.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import and_, func, not_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from core.config import dependency_scope_excluded_enabled
from models import ScanComponent

EXCLUDED_SCOPE = "excluded"


def not_excluded(scan_id: Any, component_version_id: Any) -> list[ColumnElement[bool]]:
    """``WHERE`` criteria that drop rows of excluded components; ``[]`` when off.

    Splat into ``.where()`` with the two columns of the row being judged.
    """
    if not dependency_scope_excluded_enabled():
        return []
    marked = aliased(ScanComponent)
    other = aliased(ScanComponent)
    says_excluded = (
        select(marked.id)
        .where(
            marked.scan_id == scan_id,
            marked.component_version_id == component_version_id,
            marked.dependency_scope == EXCLUDED_SCOPE,
        )
        .exists()
    )
    says_otherwise = (
        select(other.id)
        .where(
            other.scan_id == scan_id,
            other.component_version_id == component_version_id,
            func.coalesce(other.dependency_scope, "") != EXCLUDED_SCOPE,
        )
        .exists()
    )
    return [not_(and_(says_excluded, not_(says_otherwise)))]


async def excluded_component_version_ids(
    session: AsyncSession, scan_id: uuid.UUID
) -> frozenset[uuid.UUID]:
    """The component versions excluded in ``scan_id``; empty when off."""
    if not dependency_scope_excluded_enabled():
        return frozenset()
    rows = await session.execute(
        select(ScanComponent.component_version_id)
        .where(ScanComponent.scan_id == scan_id)
        .group_by(ScanComponent.component_version_id)
        .having(func.bool_and(func.coalesce(ScanComponent.dependency_scope, "") == EXCLUDED_SCOPE))
    )
    return frozenset(rows.scalars())
