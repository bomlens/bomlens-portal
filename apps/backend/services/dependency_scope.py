# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
CycloneDX ``scope: excluded`` (``DEPENDENCY_SCOPE_EXCLUDED_ENABLED``).

Showing and judging are separate. With the setting on, every component whose
rows all say ``excluded`` is *shown* as excluded. It is *left out of the gate*
only when, besides:

* the scan's rows were written by the BomLens engine result path, which stamps
  :data:`SCOPE_RULE_KEY`. An uploaded SBOM or an in-process cdxgen scan says
  whatever its author wrote, so it is judged as before. The stamp also proves
  the rows went through the collapse rule: rows written earlier kept the first
  of two collapsed entries, where an ``excluded`` may hide a required one.
  ``scan_metadata``'s own engine record is not used for this, because a client
  writes ``metadata`` when it creates a scan. A server without this setting
  stored whatever keys a client sent, so the key alone proves nothing: the
  stamp is honoured only when it is exactly :func:`scope_mark` of the scan's
  own id, which the server generates after the request is made;
* the component is a Go module (:data:`EXEMPT_PURL_PREFIX`), the case the
  engine marks from the build (only another platform compiles it in).

A component version is excluded *in a scan* when every one of its rows in that
scan says ``excluded``. One path that says anything else, including nothing
(CycloneDX reads an absent scope as ``required``), keeps it judged.

While the setting is off every helper here adds no condition at all, so the
queries are the ones they were.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from typing import Any

from sqlalchemy import ARRAY, String, and_, cast, func, literal, not_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from core.config import dependency_scope_excluded_enabled
from models import ComponentVersion, Scan, ScanComponent

EXCLUDED_SCOPE = "excluded"

#: ``scan_metadata`` key the persist step stamps on a BomLens engine result.
#: Internal, not part of the API's ``metadata``.
SCOPE_RULE_KEY = "dependency_scope_rule"
SCOPE_RULE_VERSION = 1


def scope_mark(scan_id: uuid.UUID) -> dict[str, Any]:
    """The value the persist step stores under :data:`SCOPE_RULE_KEY`."""
    return {"rule": SCOPE_RULE_VERSION, "scan_id": str(scan_id)}


def _marked(scan: Any) -> ColumnElement[bool]:
    """Whether ``scan`` (``Scan`` or an alias) carries its own :func:`scope_mark`.

    Compares the whole JSON value, so another type, rule or scan id fails.
    """
    expected = func.jsonb_build_object("rule", SCOPE_RULE_VERSION, "scan_id", cast(scan.id, String))
    condition: ColumnElement[bool] = scan.scan_metadata[SCOPE_RULE_KEY] == expected
    return condition


#: The only ecosystem the gate exemption applies to.
EXEMPT_PURL_PREFIX = "pkg:golang/"


def not_excluded(scan_id: Any, component_version_id: Any) -> list[ColumnElement[bool]]:
    """``WHERE`` criteria that drop rows of exempted components; ``[]`` when off.

    Splat into ``.where()`` with the two columns of the row being judged.
    """
    if not dependency_scope_excluded_enabled():
        return []
    marked = aliased(ScanComponent)
    other = aliased(ScanComponent)
    scan = aliased(Scan)
    version = aliased(ComponentVersion)
    engine_scan = select(scan.id).where(scan.id == scan_id, _marked(scan)).exists()
    exempt_ecosystem = (
        select(version.id)
        .where(
            version.id == component_version_id,
            version.purl_with_version.startswith(EXEMPT_PURL_PREFIX),
        )
        .exists()
    )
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
    return [not_(and_(engine_scan, exempt_ecosystem, says_excluded, not_(says_otherwise)))]


async def excluded_component_version_ids(
    session: AsyncSession, scan_id: uuid.UUID
) -> frozenset[uuid.UUID]:
    """The component versions the gate leaves out of ``scan_id``; empty when off."""
    return (await excluded_component_version_ids_by_scan(session, [scan_id])).get(
        scan_id, frozenset()
    )


async def excluded_component_version_ids_by_scan(
    session: AsyncSession, scan_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, frozenset[uuid.UUID]]:
    """:func:`excluded_component_version_ids` for several scans in one
    statement. A scan with nothing left out is not in the answer."""
    if not dependency_scope_excluded_enabled() or not scan_ids:
        return {}
    wanted = literal(list(scan_ids), ARRAY(PG_UUID(as_uuid=True)))
    rows = await session.execute(
        select(ScanComponent.scan_id, ScanComponent.component_version_id)
        .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
        .join(Scan, Scan.id == ScanComponent.scan_id)
        .where(
            ScanComponent.scan_id == func.any(wanted),
            _marked(Scan),
            ComponentVersion.purl_with_version.startswith(EXEMPT_PURL_PREFIX),
        )
        .group_by(ScanComponent.scan_id, ScanComponent.component_version_id)
        .having(func.bool_and(func.coalesce(ScanComponent.dependency_scope, "") == EXCLUDED_SCOPE))
    )
    excluded: dict[uuid.UUID, set[uuid.UUID]] = {}
    for scan_id, component_version_id in rows:
        excluded.setdefault(scan_id, set()).add(component_version_id)
    return {scan_id: frozenset(ids) for scan_id, ids in excluded.items()}
