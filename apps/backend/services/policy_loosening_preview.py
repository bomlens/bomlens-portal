# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Which projects a group move or a group deletion leaves under a weaker policy
(unit 4-05b).

A project's build-gate policy (``gate_policies``) and per-gate check policies
(``security_check_policies``) are resolved along its group chain, so moving a
group under another parent, or deleting a group with its policy rows, can
loosen what the projects below it are judged by without any policy row being
written. Stage 3 plan revision 1 decided these get no approval step: the
super admin who moves or deletes a group sees, beforehand, the projects whose
effective policy would loosen (a read-only preview), and the move or delete
records the count and the ids in its own audit row.

A project loosens when any field of its resolved build-gate policy, or of its
resolved policy for any gate, is weaker after than before
(``policy_strictness.loosens``). Archived projects count too: nothing judges
one now, but it can be restored, and is then judged along the new chain.

Group deletion is refused while the group holds a live project or a child
group (``services.admin_team_service.delete_team``), so its preview is empty
whenever the delete itself would go through; it is computed the same way so
that stays true if those rules change.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models import Project, Team
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.check_policy_service import BLOCK, RowValues, _rows, unapproved_exemptions
from services.gate_policy_judgment import (
    GATE_FIELDS,
    DeploymentFallback,
    GateRowValues,
    deployment_fallback,
    effective_gate,
    gate_chain,
)
from services.group_inheritance import inherited_path
from services.policy_strictness import loosens
from services.security_check_policy import CHECK_POLICY_FIELDS, fold_check_policy

#: Project ids a preview lists and an audit row records; the count is complete.
PROJECT_ID_LIMIT = 100


@dataclass(frozen=True)
class LooseningPreview:
    """The projects a change reaches, archived or not, and those whose policy loosens."""

    affected_project_count: int = 0
    loosened_project_ids: tuple[uuid.UUID, ...] = ()
    loosened_project_count: int = 0
    loosened_fields: Mapping[uuid.UUID, tuple[str, ...]] = field(default_factory=dict)

    def audit_extras(self) -> dict[str, Any]:
        return {
            "policy_loosened_project_count": self.loosened_project_count,
            "policy_loosened_project_ids": [str(pid) for pid in self.loosened_project_ids],
        }


@dataclass(frozen=True)
class _Policies:
    gate: Mapping[uuid.UUID | None, GateRowValues]
    checks: Mapping[str, Mapping[uuid.UUID | None, RowValues]]
    #: Per check type, the projects with an exemption (a not applicable
    #: declaration or a baseline designation) no change request approved.
    exempt: Mapping[str, frozenset[uuid.UUID]] = field(default_factory=dict)


async def _policies(session: AsyncSession, organization_id: uuid.UUID) -> _Policies:
    from services.gate_policy_service import _gate_rows

    exempt: dict[str, frozenset[uuid.UUID]] = {}
    for check_type in CHECK_TYPE_VALUES:
        by_group = await unapproved_exemptions(session, organization_id, check_type)
        exempt[check_type] = frozenset(
            exemption.project_id for found in by_group.values() for exemption in found
        )
    return _Policies(
        gate=await _gate_rows(session, organization_id),
        checks={t: await _rows(session, organization_id, t) for t in CHECK_TYPE_VALUES},
        exempt=exempt,
    )


def _without(rows: Mapping[uuid.UUID | None, Any], group_id: uuid.UUID) -> dict[Any, Any]:
    return {k: v for k, v in rows.items() if k != group_id}


def _check_chain(group_id: uuid.UUID, path: Sequence[uuid.UUID]) -> tuple[uuid.UUID, ...]:
    return (group_id, *reversed(inherited_path(path)))


def project_loosens(
    group_id: uuid.UUID,
    path_before: Sequence[uuid.UUID],
    path_after: Sequence[uuid.UUID],
    before: _Policies,
    after: _Policies,
    fallback: DeploymentFallback,
    project_id: uuid.UUID | None = None,
) -> tuple[str, ...]:
    """The fields (``gate.<field>`` or ``<check_type>.<field>``) that resolve
    weaker for a project of ``group_id``. Pure.

    ``<check_type>.exemption``: the gate starts to block while ``project_id``
    has an exemption on it no change request approved (the rule of
    :func:`services.check_policy_service.judge`)."""
    found: list[str] = []
    gate_groups_before = {k: v for k, v in before.gate.items() if k is not None}
    gate_groups_after = {k: v for k, v in after.gate.items() if k is not None}
    old = effective_gate(
        gate_chain(group_id, path_before), gate_groups_before, before.gate.get(None), fallback
    )
    new = effective_gate(
        gate_chain(group_id, path_after), gate_groups_after, after.gate.get(None), fallback
    )
    for name in GATE_FIELDS:
        if loosens(name, old[name], new[name]):
            found.append(f"gate.{name}")
    chain_before = _check_chain(group_id, path_before)
    chain_after = _check_chain(group_id, path_after)
    for check_type in CHECK_TYPE_VALUES:
        rows_before = before.checks[check_type]
        rows_after = after.checks[check_type]
        was = fold_check_policy(
            check_type,
            chain_before,
            {k: v for k, v in rows_before.items() if k is not None},
            rows_before.get(None),
        )
        now = fold_check_policy(
            check_type,
            chain_after,
            {k: v for k, v in rows_after.items() if k is not None},
            rows_after.get(None),
        )
        for name in CHECK_POLICY_FIELDS:
            if loosens(name, getattr(was, name), getattr(now, name)):
                found.append(f"{check_type}.{name}")
        if (
            project_id is not None
            and was.enforcement_mode != BLOCK
            and now.enforcement_mode == BLOCK
            and project_id in before.exempt.get(check_type, frozenset())
        ):
            found.append(f"{check_type}.exemption")
    return tuple(found)


async def _projects_in(
    session: AsyncSession, group_ids: Sequence[uuid.UUID]
) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """(project, its group) of every project of the groups, archived or not."""
    if not group_ids:
        return []
    rows = await session.execute(
        select(Project.id, Project.team_id)
        .where(Project.team_id.in_(group_ids))
        .order_by(Project.id)
    )
    return [(row.id, row.team_id) for row in rows]


def _summarize(
    projects: Sequence[tuple[uuid.UUID, uuid.UUID]],
    loosened: Mapping[uuid.UUID, tuple[str, ...]],
) -> LooseningPreview:
    ids = [pid for pid, _group in projects if loosened.get(pid)]
    return LooseningPreview(
        affected_project_count=len(projects),
        loosened_project_ids=tuple(ids[:PROJECT_ID_LIMIT]),
        loosened_project_count=len(ids),
        loosened_fields={pid: loosened[pid] for pid in ids[:PROJECT_ID_LIMIT]},
    )


async def _subtree(session: AsyncSession, group_id: uuid.UUID) -> dict[uuid.UUID, list[uuid.UUID]]:
    """The group and its descendants, each with its stored path (root first)."""
    rows = await session.execute(
        select(Team.id, Team.path).where((Team.id == group_id) | Team.path.op("@>")([group_id]))
    )
    return {row.id: list(row.path or []) for row in rows}


def moved_path(
    path: Sequence[uuid.UUID],
    group_id: uuid.UUID,
    new_parent_path: Sequence[uuid.UUID] | None,
    new_parent_id: uuid.UUID | None,
) -> list[uuid.UUID]:
    """The stored path a group of the moved subtree gets: the new parent's
    chain, then everything from the moved group down. Pure."""
    above: list[uuid.UUID] = (
        [*(new_parent_path or []), new_parent_id] if new_parent_id is not None else []
    )
    if not path or group_id not in path:
        # The moved group itself (its path does not contain it).
        return list(above)
    return [*above, *path[path.index(group_id) :]]


async def preview_reparent(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    group_id: uuid.UUID,
    new_parent_id: uuid.UUID | None,
    new_parent_path: Sequence[uuid.UUID] | None,
) -> LooseningPreview:
    """The projects of the moved subtree whose policy loosens when
    ``group_id`` moves under ``new_parent_id`` (None: to the root). The caller
    has validated the move."""
    subtree = await _subtree(session, group_id)
    projects = await _projects_in(session, list(subtree))
    if not projects:
        return LooseningPreview()
    policies = await _policies(session, organization_id)
    fallback = deployment_fallback()
    loosened: dict[uuid.UUID, tuple[str, ...]] = {}
    for project_id, project_group in projects:
        before = subtree[project_group]
        after = moved_path(before, group_id, new_parent_path or [], new_parent_id)
        loosened[project_id] = project_loosens(
            project_group, before, after, policies, policies, fallback, project_id
        )
    return _summarize(projects, loosened)


async def preview_delete(
    session: AsyncSession, *, organization_id: uuid.UUID, group_id: uuid.UUID
) -> LooseningPreview:
    """The projects below ``group_id`` whose policy loosens when the
    group and its policy rows go. Its own projects go with it."""
    subtree = await _subtree(session, group_id)
    below = [gid for gid in subtree if gid != group_id]
    projects = await _projects_in(session, below)
    if not projects:
        return LooseningPreview()
    before = await _policies(session, organization_id)
    after = _Policies(
        gate=_without(before.gate, group_id),
        checks={t: _without(rows, group_id) for t, rows in before.checks.items()},
    )
    fallback = deployment_fallback()
    loosened: dict[uuid.UUID, tuple[str, ...]] = {}
    for project_id, project_group in projects:
        path = subtree[project_group]
        after_path = [gid for gid in path if gid != group_id]
        loosened[project_id] = project_loosens(
            project_group, path, after_path, before, after, fallback, project_id
        )
    return _summarize(projects, loosened)


__all__ = [
    "PROJECT_ID_LIMIT",
    "LooseningPreview",
    "moved_path",
    "preview_delete",
    "preview_reparent",
    "project_loosens",
]
