# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which security check warnings the group admins of a project are due.

* A baseline upload key that expires within :data:`EXPIRY_WARN_DAYS` days, or
  no longer meets the conditions a baseline key has to meet (revoked, expired,
  issuer gone or demoted). Once per designation.
* A baseline key of a service account nobody is answerable for, so it cannot be
  replaced. Once per designation.
* Too many verdict units, or many new ones, which means ``scan_target`` changes
  from run to run. Again every seven days while it lasts.
* An open hold of the findings workflow (stage 2a, R15): resolutions waiting
  for a person. Once per hold, again every seven days while it stays open,
  counted on the hold itself (``last_alerted_at``, which the task sets once
  the alerts are queued). Only while ``SECURITY_FINDING_STATES_ENABLED`` is
  on, and only for a hold with a finding that has a state: a hold of
  secondary-source findings alone is not reported (R14).

Except for holds, whether a person has been told is read from their inbox, so
a person who becomes an admin later is told too. Archived projects are
skipped.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import exists, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.config import group_cascade_enabled, security_finding_states_enabled
from models import (
    APIKey,
    Membership,
    Notification,
    Project,
    ProjectSecurityCheckBaselineKey,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    User,
)
from models.auth import Group
from services.group_service import effective_role_at
from services.security_check_access import key_meets_baseline_conditions
from services.security_check_units import (
    NEW_UNITS_WINDOW_DAYS,
    unit_counts_statement,
    unit_warnings,
)
from services.service_account_service import steward_gap

KIND = "security_check"
KEY_EXPIRING = "security_check_baseline_key_expiring"
KEY_INVALID = "security_check_baseline_key_invalid"
ACCOUNT_UNOWNED = "security_check_baseline_account_unowned"
MANY_TARGETS = "security_check_many_targets"
FINDINGS_HELD = "security_check_findings_held"
MESSAGE_KEYS = (KEY_EXPIRING, KEY_INVALID, ACCOUNT_UNOWNED, MANY_TARGETS, FINDINGS_HELD)

EXPIRY_WARN_DAYS = 14
#: An open hold is reported again after this many days (R15).
HOLD_REALERT_DAYS = 7
HOLD_TABLE = "security_finding_holds"


@dataclass(frozen=True)
class Alert:
    user_id: uuid.UUID
    message_key: str
    project_id: uuid.UUID
    target_table: str
    target_id: uuid.UUID
    title: str
    body: str
    params: dict[str, Any]


async def _admins(session: AsyncSession, team_id: uuid.UUID) -> list[uuid.UUID]:
    """People whose role at the project's group is group admin. The nearest
    membership decides, so a demotion in the group overrides a parent's role."""
    path: list[uuid.UUID] = []
    if group_cascade_enabled():
        found = (
            await session.execute(select(Group.path).where(Group.id == team_id))
        ).scalar_one_or_none()
        path = list(found or [])
    rows = await session.execute(
        select(Membership.user_id, Membership.team_id, Membership.role)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.team_id.in_([team_id, *path]),
            User.is_active.is_(True),
            User.is_service_account.is_(False),
        )
    )
    roles: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for user_id, group_id, role in rows:
        roles.setdefault(user_id, {})[group_id] = role
    return [
        user_id
        for user_id, direct in roles.items()
        if effective_role_at(direct, path, team_id) == "group_admin"
    ]


async def _told(
    session: AsyncSession,
    user_id: uuid.UUID,
    message_key: str,
    target_id: uuid.UUID,
    *,
    check_type: str,
    since: datetime | None = None,
) -> bool:
    query = select(Notification.id).where(
        Notification.user_id == user_id,
        Notification.target_id == target_id,
        Notification.message_key == message_key,
        Notification.params["check_type"].astext == check_type,
    )
    if since is not None:
        query = query.where(Notification.created_at >= since)
    return (await session.execute(query.limit(1))).first() is not None


async def _problems(
    session: AsyncSession,
    designation: ProjectSecurityCheckBaselineKey,
    key: APIKey,
    project: Project,
    now: datetime,
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """``(message_key, title, body, params)`` for one active designation."""
    where = f"{designation.check_type} baseline key '{key.name}' of {project.name}"
    names: dict[str, Any] = {
        "project_name": project.name,
        "key_name": key.name,
        "check_type": designation.check_type,
    }
    found: list[tuple[str, str, str, dict[str, Any]]] = []
    if not await key_meets_baseline_conditions(session, key, project):
        found.append(
            (
                KEY_INVALID,
                f"Baseline upload key no longer valid: {project.name}",
                f"The {where} no longer counts. Uploads with it are not baseline "
                "evidence until another key is designated.",
                names,
            )
        )
    elif key.expires_at is not None and key.expires_at <= now + timedelta(days=EXPIRY_WARN_DAYS):
        expires_on = key.expires_at.date().isoformat()
        found.append(
            (
                KEY_EXPIRING,
                f"Baseline upload key expires soon: {project.name}",
                f"The {where} expires on {expires_on}. Issue and designate a new key.",
                {**names, "expires_on": expires_on},
            )
        )
    issuer = (
        await session.get(User, key.created_by_user_id)
        if key.created_by_user_id is not None
        else None
    )
    if (
        issuer is not None
        and issuer.is_service_account
        and issuer.is_active
        and await steward_gap(session, issuer) is not None
    ):
        found.append(
            (
                ACCOUNT_UNOWNED,
                f"Baseline key's service account has no steward: {project.name}",
                f"The {where} belongs to a service account nobody is answerable "
                "for, so it cannot be replaced. Assign a steward.",
                names,
            )
        )
    return found


async def _key_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    designation = ProjectSecurityCheckBaselineKey
    rows = (
        await session.execute(
            select(designation, APIKey, Project)
            .join(APIKey, APIKey.id == designation.api_key_id)
            .join(Project, Project.id == designation.project_id)
            .where(designation.revoked_at.is_(None), Project.archived_at.is_(None))
            .order_by(designation.designated_at, designation.id)
        )
    ).all()
    alerts: list[Alert] = []
    for row, key, project in rows:
        found = await _problems(session, row, key, project, now)
        if not found:
            continue
        for user_id in await _admins(session, project.team_id):
            for message_key, title, body, params in found:
                if await _told(session, user_id, message_key, row.id, check_type=row.check_type):
                    continue
                alerts.append(
                    Alert(
                        user_id=user_id,
                        message_key=message_key,
                        project_id=project.id,
                        target_table="project_security_check_baseline_keys",
                        target_id=row.id,
                        title=title,
                        body=body,
                        params=params,
                    )
                )
    return alerts


async def _target_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    counts = (await session.execute(unit_counts_statement(now))).all()
    since = now - timedelta(days=NEW_UNITS_WINDOW_DAYS)
    alerts: list[Alert] = []
    for project_id, check_type, active, new in counts:
        if not unit_warnings(active, new):
            continue
        project = await session.get(Project, project_id)
        if project is None or project.archived_at is not None:
            continue
        params = {
            "project_name": project.name,
            "check_type": check_type,
            "active": int(active),
            "new": int(new),
        }
        for user_id in await _admins(session, project.team_id):
            if await _told(
                session, user_id, MANY_TARGETS, project_id, check_type=check_type, since=since
            ):
                continue
            alerts.append(
                Alert(
                    user_id=user_id,
                    message_key=MANY_TARGETS,
                    project_id=project_id,
                    target_table="projects",
                    target_id=project_id,
                    title=f"Check scan_target of {check_type} uploads: {project.name}",
                    body=(
                        f"{check_type} of {project.name} has {active} active targets, {new} "
                        "of them new in the last seven days. A scan_target that changes "
                        "between runs keeps results from being compared."
                    ),
                    params=params,
                )
            )
    return alerts


def _hold_due(now: datetime) -> Any:
    hold = SecurityFindingHold
    return or_(
        hold.last_alerted_at.is_(None),
        hold.last_alerted_at <= now - timedelta(days=HOLD_REALERT_DAYS),
    )


async def _hold_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    hold = SecurityFindingHold
    target = SecurityFindingTarget
    finding = SecurityFinding
    with_state = exists().where(
        target.hold_id == hold.id,
        target.state == "held",
        finding.id == target.finding_id,
        finding.status.is_not(None),
    )
    rows = (
        await session.execute(
            select(hold, Project)
            .join(Project, Project.id == hold.project_id)
            .where(
                hold.status == "open",
                Project.archived_at.is_(None),
                _hold_due(now),
                with_state,
            )
            .order_by(hold.created_at, hold.id)
        )
    ).all()
    alerts: list[Alert] = []
    for row, project in rows:
        params = {
            "project_name": project.name,
            "check_type": row.check_type,
            "finding_count": row.finding_count,
            "hold_reason": row.reason,
        }
        for user_id in await _admins(session, project.team_id):
            alerts.append(
                Alert(
                    user_id=user_id,
                    message_key=FINDINGS_HELD,
                    project_id=project.id,
                    target_table=HOLD_TABLE,
                    target_id=row.id,
                    title=f"Findings held for review: {project.name}",
                    body=(
                        f"{row.check_type} of {project.name}: {row.finding_count} findings "
                        "that a run would have resolved are held. A Group Admin decides "
                        "whether they are fixed."
                    ),
                    params=params,
                )
            )
    return alerts


def mark_holds_alerted(session: Session, hold_ids: Sequence[uuid.UUID], now: datetime) -> int:
    """Record that the open holds were reported (R15). The caller commits.

    The same due condition as the query, so two passes that overlap record
    one alert time.
    """
    if not hold_ids:
        return 0
    hold = SecurityFindingHold
    result = session.execute(
        update(hold)
        .where(hold.id.in_(list(hold_ids)), hold.status == "open", _hold_due(now))
        .values(last_alerted_at=now),
        execution_options={"synchronize_session": False},
    )
    return int(result.rowcount)


async def due_alerts(session: AsyncSession, now: datetime) -> list[Alert]:
    alerts = [*await _key_alerts(session, now), *await _target_alerts(session, now)]
    if security_finding_states_enabled():
        alerts.extend(await _hold_alerts(session, now))
    return alerts


__all__ = [
    "ACCOUNT_UNOWNED",
    "EXPIRY_WARN_DAYS",
    "FINDINGS_HELD",
    "HOLD_REALERT_DAYS",
    "KEY_EXPIRING",
    "KEY_INVALID",
    "KIND",
    "MANY_TARGETS",
    "MESSAGE_KEYS",
    "Alert",
    "due_alerts",
    "mark_holds_alerted",
]
