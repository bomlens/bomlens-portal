# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Observation period counts (stage 4, unit 4-15): how many commits a gate that
only observes or warns would have stopped had it blocked.

Read from the stored verdicts (``gate_verdicts``, unit 4-10), so the numbers
are what was decided at the time, under the policy of the time. Nothing is
evaluated again.

What is counted:

* The head verdict of each ``(project, commit)`` created inside the window.
  A commit with heads under two status names (the project's repository moved)
  counts once, by its newest head.
* Per gate of that verdict whose stored ``enforcement_mode`` is ``observe`` or
  ``warn``: one observed commit, and one would-block commit when its stored
  ``verdict`` is ``fail``. A gate that already blocks is not counted.
* Live projects the caller can read, attributed to the group each one is in
  now. Archived projects are left out: these are the commits being judged now.
  ``policy_loosening_preview`` counts them, since a restore brings them back.

``verdict`` answers for the policy's mode. The commit status of an upload gate
can be capped to observe whatever the mode (``commit_status_observe_reason``,
D4-3); the count does not apply that cap.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, column, func, literal, select, true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import can_access_group, team_scope_filter
from core.security import CurrentUser
from models import GateVerdict, Project, Team
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.group_inheritance import inherited_path

DEFAULT_WINDOW_DAYS = 30
MAX_WINDOW_DAYS = 90
#: The enforcement modes that let a failing gate through.
NON_BLOCKING_MODES: tuple[str, ...] = ("observe", "warn")


class ObservationScopeNotFound(LookupError):
    """The group does not exist or is not the caller's to see."""


@dataclass(frozen=True)
class GateCounts:
    check_type: str
    observed_commits: int = 0
    would_block_commits: int = 0
    observed_projects: int = 0
    would_block_projects: int = 0


@dataclass(frozen=True)
class ObservationCounts:
    window_days: int
    since: datetime
    #: Every gate, in ``CHECK_TYPE_VALUES`` order, over everything in scope.
    totals: tuple[GateCounts, ...]
    #: Per group that has an observed verdict, ordered by group id.
    groups: tuple[tuple[uuid.UUID, tuple[GateCounts, ...]], ...]


async def _group_filter(session: AsyncSession, actor: CurrentUser, group_id: uuid.UUID) -> Any:
    """Projects the policy of ``group_id`` reaches: the group's own and, with
    the cascade on, its descendants'."""
    path = (
        await session.execute(select(Team.id, Team.path).where(Team.id == group_id))
    ).one_or_none()
    if path is None or not await can_access_group(session, actor, group_id):
        raise ObservationScopeNotFound(f"group {group_id} not found")
    subtree = select(Team.id).where(Team.id == group_id)
    # ``inherited_path`` answers empty with the cascade off; a probe with the
    # group itself says which it is.
    if inherited_path([group_id]):
        subtree = select(Team.id).where((Team.id == group_id) | Team.path.op("@>")([group_id]))
    return Project.team_id.in_(subtree)


def _total(check_type: str, groups: Iterable[Mapping[str, GateCounts]]) -> GateCounts:
    """One gate summed over groups. A project is in one group, so project
    counts add up as commit counts do."""
    found = [g[check_type] for g in groups if check_type in g]
    return GateCounts(
        check_type=check_type,
        observed_commits=sum(c.observed_commits for c in found),
        would_block_commits=sum(c.would_block_commits for c in found),
        observed_projects=sum(c.observed_projects for c in found),
        would_block_projects=sum(c.would_block_projects for c in found),
    )


async def observation_counts(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    window_days: int = DEFAULT_WINDOW_DAYS,
    group_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
) -> ObservationCounts:
    """The counts in scope. ``group_id`` narrows to the projects that group's
    policy reaches (404 when hidden); ``organization_id`` to one organization
    (nothing when the caller sees none of it)."""
    # The database clock: ``created_at`` is written by it.
    since: datetime = (
        await session.execute(select(func.now() - timedelta(days=window_days)))
    ).scalar_one()

    conditions = [
        GateVerdict.is_head.is_(True),
        GateVerdict.created_at >= since,
        Project.archived_at.is_(None),
        team_scope_filter(actor),
    ]
    if actor.api_key_project_id is not None:
        conditions.append(Project.id == actor.api_key_project_id)
    if group_id is not None:
        conditions.append(await _group_filter(session, actor, group_id))
    if organization_id is not None:
        conditions.append(
            Project.team_id.in_(select(Team.id).where(Team.organization_id == organization_id))
        )

    heads = (
        select(
            GateVerdict.project_id,
            GateVerdict.checks,
            Project.team_id.label("group_id"),
        )
        .join(Project, Project.id == GateVerdict.project_id)
        .where(*conditions)
        .distinct(GateVerdict.project_id, GateVerdict.commit_sha)
        .order_by(
            GateVerdict.project_id,
            GateVerdict.commit_sha,
            GateVerdict.created_at.desc(),
            GateVerdict.id.desc(),
        )
        .subquery("heads")
    )
    entry = (
        func.jsonb_array_elements(heads.c.checks)
        .table_valued(column("value", JSONB))
        .lateral("entry")
    )
    check_type = entry.c.value["check_type"].astext
    observed = entry.c.value["policy"]["enforcement_mode"].astext.in_(NON_BLOCKING_MODES)
    blocked = and_(observed, entry.c.value["verdict"].astext == literal("fail"))
    rows = await session.execute(
        select(
            heads.c.group_id,
            check_type.label("check_type"),
            func.count().label("observed_commits"),
            func.count().filter(blocked).label("would_block_commits"),
            func.count(heads.c.project_id.distinct()).label("observed_projects"),
            func.count(heads.c.project_id.distinct()).filter(blocked).label("would_block_projects"),
        )
        .select_from(heads)
        .join(entry, true())
        # ``checks`` is stored JSON: a gate name outside today's vocabulary
        # (another release wrote it) is not one the response can carry.
        .where(observed, check_type.in_(CHECK_TYPE_VALUES))
        .group_by(heads.c.group_id, check_type)
    )

    by_group: dict[uuid.UUID, dict[str, GateCounts]] = {}
    for row in rows:
        by_group.setdefault(row.group_id, {})[row.check_type] = GateCounts(
            check_type=row.check_type,
            observed_commits=row.observed_commits,
            would_block_commits=row.would_block_commits,
            observed_projects=row.observed_projects,
            would_block_projects=row.would_block_projects,
        )

    totals = tuple(_total(name, by_group.values()) for name in CHECK_TYPE_VALUES)
    return ObservationCounts(
        window_days=window_days,
        since=since,
        totals=totals,
        groups=tuple(
            (gid, tuple(found[name] for name in CHECK_TYPE_VALUES if name in found))
            for gid, found in sorted(by_group.items())
        ),
    )


__all__ = [
    "DEFAULT_WINDOW_DAYS",
    "MAX_WINDOW_DAYS",
    "NON_BLOCKING_MODES",
    "GateCounts",
    "ObservationCounts",
    "ObservationScopeNotFound",
    "observation_counts",
]
